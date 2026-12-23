"""Fixed RDS metric queries for Grafana panel 05.9 and read-only CLI verification."""
import argparse
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import subprocess
import tempfile

REGION = "ap-southeast-1"
DB = "asg-mysql-prod"
DS = {"uid": "asg-cloudwatch", "type": "cloudwatch"}
METRICS = {
    "connections": "DatabaseConnections",
    "readlat": "ReadLatency", "writelat": "WriteLatency",
    "reads": "ReadIOPS", "writes": "WriteIOPS",
}
EXPRESSIONS = {
    "readms": ("IF((reads > 0) AND (FILL(readlat, -1) >= 0), readlat * 1000)", "Read I/O latency"),
    "writems": ("IF((writes > 0) AND (FILL(writelat, -1) >= 0), writelat * 1000)", "Write I/O latency"),
}


def targets():
    """Grafana CloudWatch exact-match queries. No metric discovery or wildcard search."""
    result = []
    for ref, key in zip("ABCDEFG", [*METRICS, *EXPRESSIONS]):
        target = dict(datasource=DS, refId=ref, id=key, region=REGION, queryMode="Metrics",
                      type="timeSeriesQuery", returnData=key in EXPRESSIONS or key == "connections",
                      metricQueryType=0, metricEditorMode=0, period="60", statistic="Average",
                      matchExact=True, hide=key in METRICS and key != "connections")
        if key in METRICS:
            target.update(namespace="AWS/RDS", metricName=METRICS[key],
                          dimensions={"DBInstanceIdentifier": DB})
            if key == "connections":
                target["label"] = "Connections"
        else:
            expr, label = EXPRESSIONS[key]
            target.update(metricEditorMode=1, expression=expr, label=label)
        result.append(target)
    return result


def metric_queries():
    queries = []
    for target in targets():
        query = dict(Id=target["id"], ReturnData=True)
        if "expression" in target:
            query.update(Expression=target["expression"], Period=60)
        else:
            metric = dict(Namespace=target["namespace"], MetricName=target["metricName"],
                          Dimensions=[dict(Name=k, Value=v) for k, v in target["dimensions"].items()])
            query["MetricStat"] = dict(Metric=metric, Period=60, Stat="Average")
        queries.append(query)
    return queries


def validate(rows, end):
    data = {}
    for row in rows:
        key = row["Id"]
        if row["StatusCode"] != "Complete" or key in data:
            raise ValueError(f"Incomplete or duplicate series: {key}")
        stamps = [datetime.fromisoformat(t.replace("Z", "+00:00")) for t in row["Timestamps"]]
        data[key] = dict(zip(stamps, row["Values"], strict=True))
        if len(data[key]) != len(stamps):
            raise ValueError("Duplicate timestamp")
    if set(data) != set(METRICS) | set(EXPRESSIONS):
        raise ValueError("Unexpected CloudWatch result set")
    for key in METRICS:
        if not data[key] or not timedelta(0) <= end - max(data[key]) <= timedelta(minutes=5):
            raise ValueError(f"Missing or stale metric: {key}")
        if any(value < 0 for value in data[key].values()):
            raise ValueError(f"Invalid metric: {key}")
    for direction in ("read", "write"):
        latency = data[direction + "lat"]
        ops = data[direction + "s"]
        observed = data[direction + "ms"]
        expected = {t: v * 1000 for t, v in latency.items() if ops.get(t, 0) > 0}
        if observed.keys() != expected.keys() or any(
                abs(observed[t] - value) > 1e-8 for t, value in expected.items()):
            raise ValueError(f"IOPS/latency mismatch: {direction}")
    return data


def check():
    # Allow late delivery of the newest CloudWatch samples.
    end = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=2)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "queries.json"
        path.write_text(json.dumps(metric_queries()), encoding="ascii")
        output = subprocess.check_output([
            "aws", "cloudwatch", "get-metric-data", "--region", REGION,
            "--start-time", (end - timedelta(minutes=30)).isoformat(),
            "--end-time", end.isoformat(), "--metric-data-queries", "file://" + str(path),
            "--output", "json", "--no-cli-pager"], timeout=45)
    data = validate(json.loads(output)["MetricDataResults"], end)
    for key, values in data.items():
        print(key, len(values), "samples", max(values.items()) if values else "No I/O")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--check-aws", action="store_true", help="Run one billable GetMetricData check")
    if parser.parse_args().check_aws:
        check()
    else:
        print(json.dumps(targets(), indent=2))
