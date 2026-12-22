"""Generate only the three provisioned ASG dashboards. Run with --check in CI."""
from pathlib import Path
import argparse
import json

ROOT = Path(__file__).resolve().parent / "dashboards"
DS = {"type": "prometheus", "uid": "asg-prometheus"}
PAGES = [
    ("asg-overview", "asg-security-overview", "01 · Tổng quan Gateway"),
    ("asg-rule-based-detections", "asg-rule-based-detections", "03 · Quyết định bảo mật"),
    ("asg-ml-adaptive-detections", "asg-ml-adaptive-detections", "04 · ML và Adaptive"),
]
HTTP = "asg_http_requests_total"
SEC = "nginx_security_decisions_total"
ML = "nginx_ml_decisions_total"
APP = 'traffic_class="application"'
RATE = "suffix:lượt/phút"


def series(name, labels=""):
    return name + '{job="adaptive_security_gateway"' + ("," + labels if labels else "") + "}"


UP = series("up")
FRESH = f"min({UP}) == 1 and (time() - min(timestamp({UP}))) < 45"
MODE = "max(" + series("asg_ml_mode") + ")"


def aggregate(name, labels="", group="", rate=False):
    fn = "rate" if rate else "increase"
    window = "5m" if rate else "$__range"
    by = f" by ({group}) " if group else ""
    expr = f"sum{by}({fn}({series(name, labels)}[{window}]))"
    return expr + " * 60" if rate else expr


def positive(expr):
    return f"({expr}) > 0"


def ratio(num, denom):
    return f"({num}) / ({positive(denom)})"


def panel(title, desc, expr, unit="short", *, legend="", chart=False, color="blue",
          digits=None, mapping=None, gate=True):
    defaults = dict(unit=unit, noValue="Chưa đủ mẫu", min=0,
                    color={"mode": "palette-classic"} if chart else {"mode": "fixed", "fixedColor": color})
    if digits is not None:
        defaults["decimals"] = digits
    if mapping:
        defaults["mappings"] = [{"type": "value", "options": {
            str(i): dict(text=text, color=c) for i, (text, c) in enumerate(mapping)}}]
    if chart:
        defaults["custom"] = dict(drawStyle="line", lineWidth=2, fillOpacity=7,
                                  spanNulls=False, showPoints="auto", pointSize=4)
        options = dict(legend=dict(displayMode="list", placement="bottom", showLegend=True),
                       tooltip=dict(mode="multi", sort="desc"))
    else:
        options = dict(reduceOptions=dict(values=False, calcs=["last"], fields=""),
                       textMode="auto", graphMode="none", colorMode="value", justifyMode="center")
    queries = expr if isinstance(expr, list) else [(legend, expr)]
    targets = []
    for i, (label, query) in enumerate(queries):
        if gate:
            query = f"({query}) and on() ({FRESH})"
        targets.append(dict(datasource=DS, expr=query, legendFormat=label, refId=chr(65+i),
                            instant=not chart, range=chart))
    return dict(title=title, description=desc, type="timeseries" if chart else "stat", datasource=DS,
                targets=targets, fieldConfig=dict(defaults=defaults, overrides=[]), options=options)


def row(d, *panels, height=4):
    y = max((p["gridPos"]["y"] + p["gridPos"]["h"] for p in d["panels"]), default=0)
    w = 24 // len(panels)
    for x, p in enumerate(panels):
        p.update(id=len(d["panels"])+1, gridPos=dict(x=x*w, w=w, y=y, h=height))
        d["panels"].append(p)


def page(index, intro):
    _, uid, title = PAGES[index]
    links = [dict(type="link", title=label, url=f"/d/{dest}", keepTime=True, targetBlank=False)
             for _, dest, label in PAGES if dest != uid]
    d = dict(uid=uid, id=None, title="ASG · " + title, version=2, schemaVersion=41,
             editable=False, tags=["adaptive-security-gateway", "monitoring"], timezone="browser",
             time={"from": "now-6h", "to": "now"}, refresh="30s", graphTooltip=1, links=links,
             annotations={"list": []}, templating={"list": []}, panels=[])
    row(d, dict(type="text", title="", transparent=True, options=dict(mode="markdown",
        content=f"**{intro}**  \nTổng ước tính theo khoảng đã chọn. Đường biểu diễn dùng cửa sổ 5 phút. "
                "No data = thiếu dữ liệu. Sự kiện trước mẫu đầu có thể bị bỏ sót.")), height=3)
    health = panel("Thu thập Gateway", "Trạng thái scrape tại cuối khoảng. Mẫu cũ hơn 45 giây bị ẩn.",
                   f"min({UP}) and (time() - min(timestamp({UP}))) < 45", gate=False,
                   mapping=[("Mất kết nối", "red"), ("Đang thu thập", "green")])
    coverage = panel("Độ phủ scrape", "Số scrape thành công chia số dự kiến, chu kỳ 15 giây. "
                     "Không đo uptime website. Kiểm tra độ phủ trước khi so sánh tổng.",
                     f"clamp_max(min(sum_over_time({UP}[$__range])) / ($__range_s / 15), 1)",
                     "percentunit", digits=1, gate=False)
    return d, health, coverage


def count(title, desc, name, labels="", color="blue"):
    return panel(title, desc + " Ước tính từ mức tăng từng chuỗi trong khoảng chọn. "
                 "Có thể thiếu sự kiện trước lần scrape đầu tiên.",
                 aggregate(name, labels), color=color, digits=1)


def trend(title, desc, name, group, legend, labels="", active=False):
    expr = aggregate(name, labels, group, True)
    return panel(title, desc, positive(expr) if active else expr, RATE, legend=legend, chart=True)


def quantiles(title, metric, desc, unit, labels=""):
    buckets = series(metric + "_bucket", labels)
    data = f"sum by (le) (rate({buckets}[5m]))"
    samples = aggregate(metric + "_count", labels, rate=True)
    return panel(title, desc + " Phân vị ước tính trong 5 phút, ẩn khi không có quan sát mới.",
                 [(f"p{q}", f"histogram_quantile({q/100}, {data}) and on() ({positive(samples)})")
                  for q in (50, 95)], unit, chart=True)


def sample_trend(title, metric, labels=""):
    return panel(title, "Số quan sát ước tính trong 5 phút tương ứng với phân vị. "
                 "Ít mẫu làm p95 kém ổn định. Không dùng để đếm sự kiện chính xác.",
                 f"sum(increase({series(metric + '_count', labels)}[5m]))",
                 chart=True, legend="Số quan sát")


def overview():
    d, health, coverage = page(0, "Traffic ứng dụng gồm cả bot, redirect và tài nguyên tĩnh. Health và metrics được tách riêng.")
    latency = "asg_http_request_duration_seconds"
    row(d, health, coverage,
        count("Request ứng dụng", "Tất cả HTTP thuộc nhóm application.", HTTP, APP),
        panel("Tỷ lệ HTTP 403 và 429", "Chia số phản hồi 403 hoặc 429 cho tổng request ứng dụng. "
              "Trống nếu không có request. Mã HTTP có thể đến từ backend.",
              ratio(aggregate(HTTP, APP + ',status=~"403|429"'), aggregate(HTTP, APP)),
              "percentunit", digits=2))
    row(d, *(count(title, desc, HTTP, labels) for title, desc, labels in [
        ("Scrape /metrics", "Lượt gọi endpoint metrics trên cổng 9145.", 'traffic_class="metrics"'),
        ("Kiểm tra sức khỏe", "Lượt gọi /health/ trên HTTP hoặc HTTPS.", 'traffic_class="health"'),
        ("Traffic khác", "ACME qua HTTP và các đường dẫn còn lại ngoài ứng dụng.", 'traffic_class="other"'),
        ("Ứng dụng · HTTP 5xx", "Phản hồi lỗi máy chủ, chỉ tính nhóm application.", APP + ',status=~"5.."')]))
    row(d, *(count(f"Ứng dụng · HTTP {code}", desc, HTTP, APP + f',status="{code}"') for code, desc in [
        (403, "Từ chối truy cập từ Gateway hoặc backend."),
        (429, "Giới hạn tần suất từ Gateway hoặc backend."),
        (503, "Dịch vụ không khả dụng. Đã thuộc nhóm 5xx.")]))
    row(d, trend("Lưu lượng theo nhóm", "Mỗi request thuộc một nhóm.", HTTP, "traffic_class", "{{traffic_class}}"),
        trend("Ứng dụng · mã HTTP", "Chỉ hiện mã có lượt trong cửa sổ 5 phút.", HTTP, "status", "HTTP {{status}}", APP, active=True),
        height=8)
    row(d, quantiles("Ứng dụng · thời gian phản hồi", latency, "Thời gian tại Gateway, gồm cả xử lý upstream.", "s", APP),
        sample_trend("Ứng dụng · số mẫu latency trong 5 phút", latency, APP), height=8)
    row(d, panel("Độ trễ p95 theo nhóm", "So sánh các nhóm có quan sát mới trong 5 phút.",
                 f"histogram_quantile(0.95, sum by (traffic_class, le) (rate({series(latency+'_bucket')}[5m])))",
                 "s", chart=True, legend="{{traffic_class}}"),
        panel("Đối soát lưu lượng", "Hai đường phải gần trùng nhau sau đồng bộ. Không cộng hai đường. "
              "Các chuỗi mới có thể chưa có đủ lịch sử.",
              [("HTTP cũ", aggregate("nginx_http_requests_total", rate=True)),
               ("Tổng 4 nhóm", aggregate(HTTP, rate=True))], RATE, chart=True), height=8)
    return d


REASONS = [
    ("Bad Bot", "bad_bot_scanner|bad_bot_headless", "Scanner hoặc trình duyệt headless."),
    ("Brute Force", "brute_force_attack", "Quyết định với lý do brute_force_attack."),
    ("IP Blacklist", "ip_blacklist(_manual|_auto|_cached)?", "Danh sách chặn thủ công, tự động hoặc cache."),
    ("Geo Block", "geo_block", "Chính sách địa lý."),
    ("XFF", "xff_.*", "Kiểm tra chuỗi X-Forwarded-For."),
    ("JWT", "jwt_.*", "Lý do liên quan xác thực JWT."),
    ("SQL Injection", "waf_sqli", "Lý do WAF SQLi."),
    ("Cross-site scripting", "waf_xss", "Lý do WAF XSS."),
    ("Rate Limit", "rate_limit_.*|redis_rate_exceeded", "Lý do giới hạn tần suất tại Gateway hoặc Redis."),
    ("Risk Engine", "risk_block|risk_limit", "Điểm rủi ro dẫn tới block hoặc limit."),
    ("Kiểm tra đầu vào", "inspection_invalid|inspection_limit|inspection_unsupported", "Từ chối khi kiểm tra nội dung."),
]


def security():
    d, health, coverage = page(1, "Hành động và lý do mô tả cùng quyết định cuối. Không cộng hai nhóm hoặc suy ra số cuộc tấn công.")
    actions = 'action=~"block|limit|reject"'
    row(d, health, coverage,
        count("Tổng lượt can thiệp", "Gồm block, limit và reject từ mọi nguồn, kể cả Adaptive nếu có.", SEC, actions),
        panel("Chuỗi có reset", "Số chuỗi quyết định bị giảm ít nhất một lần. Một lần thay container có thể ảnh hưởng nhiều chuỗi.",
              f"sum(resets({series(SEC)}[$__range]) > bool 0)", digits=0))
    row(d, *(count(title, desc, SEC, f'action="{action}"', "orange") for title, desc, action in [
        ("Block · 403", "Gateway chặn request.", "block"),
        ("Limit · 429", "Gateway giới hạn tần suất.", "limit"),
        ("Reject · kiểm tra đầu vào", "HTTP 400, 413, 415 hoặc 431 do kiểm tra nội dung.", "reject"),
        ("Unavailable · 503", "Không thể xử lý. Tách khỏi tổng can thiệp.", "unavailable")]))
    groups = [count(title, desc + " Chỉ tính lý do cuối, không tính tín hiệu trung gian.", SEC,
                    actions + f',reason=~"{regex}"') for title, regex, desc in REASONS]
    known = "|".join(r for _, r, _ in REASONS)
    groups.append(count("Lý do khác", "Lý do ngoài các nhóm trên. Trống nếu chưa có chuỗi phù hợp.", SEC,
                        actions + f',reason!~"{known}"'))
    for i in range(0, len(groups), 3):
        row(d, *groups[i:i+3])
    row(d, trend("Quyết định theo hành động", "Unavailable được vẽ riêng.", SEC, "action", "{{action}}"),
        panel("Lý do có phát sinh", "Chỉ hiển thị lý do có tốc độ dương trong cửa sổ 5 phút.",
              positive(aggregate(SEC, actions, "reason", True)), RATE, legend="{{reason}}", chart=True), height=8)
    risk = "nginx_security_risk_score"
    row(d, quantiles("Điểm rủi ro · thang 0–100", risk, "Chỉ dùng điểm cuối hợp lệ của pass, block và limit.", "short"),
        sample_trend("Điểm rủi ro · số mẫu trong 5 phút", risk), height=8)
    row(d, panel("Đối soát · block tích lũy", "Giá trị cuối từ lúc bộ đếm khởi tạo hoặc reset. "
                 "Dùng để phát hiện chênh lệch khi mất mẫu đầu. Không cộng vào tổng theo khoảng.",
                 'sum(' + series(SEC, 'action="block"') + ')', digits=0),
        panel("Đối soát · chuỗi mới thiếu mốc 0", "Số chuỗi quyết định có giá trị tại cuối khoảng, "
              "không hiện diện ở đầu khoảng và chưa từng ghi nhận 0 trong khoảng. "
              "Kiểm tra log trước khi dùng tổng để báo cáo.",
              f"sum(((min_over_time({series(SEC)}[$__range]) > bool 0) and {series(SEC)}) "
              f"unless {series(SEC)} offset $__range) or (0 * count({series(SEC)}))", digits=0))
    return d


def ml():
    d, health, coverage = page(2, "Một verdict có thể dùng nhiều lần. Fallback là lượt đánh giá dự phòng, không phải số lần dịch vụ lỗi.")
    cache, predict = "asg_ml_cache_lookups_total", "asg_ml_predict_total"
    fallback, refresh = "asg_ml_fallback_total", "asg_ml_refresh_total"
    errors = 'result=~"timeout|transport_error|http_error|invalid_response"'
    row(d, health, coverage,
        panel("Chế độ cuối khoảng", "Cấu hình Gateway. Shadow chỉ quan sát. Off không tạo thêm lượt đánh giá.",
              MODE, mapping=[("Tắt", "gray"), ("Shadow", "blue"), ("Enforce", "orange")]),
        count("Lượt đánh giá", "Mỗi lượt hook ghi một outcome. Không phải số lần gọi HTTP.", ML))
    row(d, count("Benign", "Outcome benign của hook.", ML, 'outcome="benign"'),
        count("Shadow · bất thường", "Chỉ anomaly ở chế độ quan sát.", ML, 'mode="shadow",outcome="anomaly"', "orange"),
        count("Enforce · block hoặc throttle", "Kết quả Adaptive ở chế độ thực thi. Không cộng vào tổng block Gateway.",
              ML, 'mode="enforce",outcome=~"block|throttle"'),
        count("Lượt dự phòng", "Lượt fallback được ghi với lý do. Xem phân rã bên dưới.", fallback, color="orange"))
    row(d, count("Cache hit", "Có verdict, kể cả abstention.", cache, 'result="hit"'),
        count("Cache miss", "Không có khóa tại lúc đọc. Có thể do cache lạnh hoặc hết TTL.", cache, 'result="miss"'),
        count("Cache không hợp lệ", "Dữ liệu hỏng hoặc trạng thái không nhận diện.", cache, 'result="invalid"'),
        panel("Tỷ lệ fallback", "Số outcome fallback chia tổng outcome cùng phạm vi, gồm mọi mode. Trống khi chưa đánh giá.",
              ratio(aggregate(ML, 'outcome="fallback"'), aggregate(ML)), "percentunit", digits=1))
    row(d, count("Predict thành công", "Lần gọi HTTP trả verdict ok.", predict, 'result="success"'),
        count("Predict lỗi", "Gồm timeout, lỗi kết nối, HTTP và phản hồi sai. Timeout là tập con.", predict, errors, "orange"),
        count("Trong đó · timeout", "Chỉ tính lần gọi thực tế quá hạn.", predict, 'result="timeout"', "orange"),
        count("Model từ chối kết luận", "Abstention được tính riêng với lỗi dịch vụ.", predict, 'result="abstention"'))
    row(d, count("Dự phòng · chưa có verdict", "Thiếu kết quả khi đọc cache, chưa biết do đâu.", fallback, 'reason="no_verdict"'),
        count("Dự phòng · từng timeout", "Có dấu vết timeout trước đó. Có thể lặp lại trên nhiều lượt.", fallback,
              'reason="previous_timeout"'),
        count("Dự phòng · lý do còn lại", "Bao gồm cache lỗi, phản hồi sai, abstention và các lỗi trước đó.", fallback,
              'reason!~"previous_timeout|no_verdict"'))
    row(d, trend("Kết quả theo chế độ", "Mỗi lượt đánh giá có một outcome.", ML, "mode, outcome", "{{mode}} · {{outcome}}"),
        trend("Fallback theo lý do", "no_verdict là thiếu kết quả. previous_* là dấu vết lỗi trước đó, "
              "có thể lặp trên nhiều request. Chỉ hiện lý do có phát sinh.", fallback, "mode, reason",
              "{{mode}} · {{reason}}", active=True), height=8)
    row(d, trend("Lập lịch refresh", "Scheduled là đã lập lịch, skipped là bỏ qua, schedule_error là lỗi timer.",
                 refresh, "result", "{{result}}"),
        trend("Lỗi xử lý refresh", "Theo giai đoạn khởi tạo client, mã hóa, ghi cache hoặc callback.",
              "asg_ml_refresh_errors_total", "stage", "{{stage}}"), height=8)
    row(d, trend("Kết quả gọi /predict", "Đếm từng lần gọi hoàn tất, gồm cả abstention.", predict, "result", "{{result}}"),
        trend("Tra cứu cache", "Lượt đọc từ cache theo kết quả.", cache, "result", "{{result}}"), height=8)
    for metric, title, desc, unit in [
        ("asg_ml_predict_duration_seconds", "Thời gian gọi /predict", "Thời gian tại client, gồm cả lần gọi lỗi.", "s"),
        ("nginx_ml_if_score", "Điểm Isolation Forest", "Phân bố điểm trên các verdict được dùng, có thể lặp do cache.", "short"),
    ]:
        row(d, quantiles(title, metric, desc, unit), sample_trend(title + " · số mẫu trong 5 phút", metric), height=8)
    return d


def dashboards():
    for (filename, _, _), build in zip(PAGES, (overview, security, ml), strict=True):
        yield ROOT / (filename + ".json"), build()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    for path, dashboard in dashboards():
        # Use bytes so Windows cannot translate LF on write or mask CRLF on check.
        rendered = (json.dumps(dashboard, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        if args.check:
            if path.read_bytes() != rendered:
                raise SystemExit(f"Regenerate {path.name} (UTF-8, LF) with python grafana/generate.py")
        else:
            path.write_bytes(rendered)
        print(path.name, len(dashboard["panels"]), "panels")
