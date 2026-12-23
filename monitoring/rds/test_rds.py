"""Offline contracts for the RDS CloudWatch integration. No AWS SDK or credentials."""
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import unittest

import rds

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


class CloudWatch(unittest.TestCase):
    def test_datasource(self):
        config = (ROOT / "grafana/provisioning/datasources/cloudwatch.yml").read_text(encoding="utf-8")
        for value in ("uid: asg-cloudwatch", "type: cloudwatch", "authType: default",
                      "defaultRegion: ap-southeast-1", "isDefault: false", "editable: false"):
            self.assertIn(value, config)
        for value in ("accessKey", "secretKey", "secureJsonData", "endpoint:", "assumeRoleArn"):
            self.assertNotIn(value, config)

    def test_region_limited_policy(self):
        policy = json.loads((HERE / "get-metric-data.json").read_text(encoding="ascii"))
        self.assertEqual(len(policy["Statement"]), 1)
        statement = policy["Statement"][0]
        self.assertEqual(statement["Effect"], "Allow")
        self.assertEqual(statement["Action"], "cloudwatch:GetMetricData")
        self.assertEqual(statement["Condition"], {"StringEquals": {"aws:RequestedRegion": rds.REGION}})

    def test_fixed_queries(self):
        targets = rds.targets()
        self.assertEqual([t["refId"] for t in targets if not t["hide"]], ["A", "F", "G"])
        self.assertEqual(len({t["id"] for t in targets}), 7)
        self.assertTrue(all(t["datasource"] == rds.DS and t["region"] == rds.REGION for t in targets))
        stats = [q["MetricStat"] for q in rds.metric_queries() if "MetricStat" in q]
        self.assertEqual(len(stats), 5)
        self.assertEqual({s["Metric"]["MetricName"] for s in stats},
                         {"DatabaseConnections", "ReadLatency", "WriteLatency", "ReadIOPS", "WriteIOPS"})
        for stat in stats:
            self.assertEqual((stat["Period"], stat["Stat"]), (60, "Average"))
            self.assertEqual(stat["Metric"]["Namespace"], "AWS/RDS")
            self.assertEqual(stat["Metric"]["Dimensions"],
                             [dict(Name="DBInstanceIdentifier", Value="asg-mysql-prod")])

    def setUp(self):
        self.end = datetime(2026, 1, 1, 0, 2, tzinfo=timezone.utc)
        stamps = ["2026-01-01T00:01:00Z", "2026-01-01T00:00:00Z"]
        self.rows = [dict(Id=key, Timestamps=stamps[:len(values)], Values=values, StatusCode="Complete")
                     for key, values in dict(connections=[4, 5], reads=[1, 0], writes=[2, 3],
                                             readlat=[0, 0], writelat=[0.002, 0.001],
                                             readms=[0], writems=[2, 1]).items()]

    def test_zero_is_valid_only_when_busy(self):
        rds.validate(self.rows, self.end)
        self.rows[-2].update(Timestamps=self.rows[0]["Timestamps"], Values=[0, 0])
        with self.assertRaisesRegex(ValueError, "mismatch"):
            rds.validate(self.rows, self.end)

    def test_idle_database(self):
        self.rows[1]["Values"] = [0, 0]
        self.rows[-2].update(Timestamps=[], Values=[])
        rds.validate(self.rows, self.end)

    def test_missing_latency_not_filled(self):
        self.rows[4].update(Timestamps=["2026-01-01T00:01:00Z"], Values=[0.002])
        self.rows[-1].update(Timestamps=["2026-01-01T00:01:00Z"], Values=[2])
        rds.validate(self.rows, self.end)

    def test_stale_or_partial(self):
        with self.assertRaises(ValueError):
            rds.validate(self.rows, self.end + timedelta(minutes=10))
        self.rows[0]["StatusCode"] = "PartialData"
        with self.assertRaises(ValueError):
            rds.validate(self.rows, self.end)

    def test_missing_or_duplicate_series(self):
        for rows in (self.rows[1:], self.rows + self.rows[:1]):
            with self.assertRaises(ValueError):
                rds.validate(rows, self.end)

    def test_wrong_units(self):
        self.rows[-1]["Values"] = [0.002, 0.001]
        with self.assertRaisesRegex(ValueError, "mismatch"):
            rds.validate(self.rows, self.end)
