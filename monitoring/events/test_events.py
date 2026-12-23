import json
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import events
import panels

ROOT = Path(__file__).resolve().parents[2]


def line(**fields):
    row = dict(timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
               schema_version=3, reason="waf_xss", action="block", route_class="main", status=403,
               uri="private", request_id="private", ip="private", account="private", token="private")
    row.update(fields)
    return (json.dumps(row) + "\n").encode()


class Projection(unittest.TestCase):
    def test_contract_matches_gateway(self):
        lua = (ROOT / "nginx/lua/metrics_labels.lua").read_text(encoding="utf-8")
        source = lua.split("local REASON_PRIORITY = {")[1].split("}")[0]
        self.assertEqual(set(re.findall('"([a-z_]+)"', source)), events.POLICY)
        conf = (ROOT / "nginx/nginx.conf").read_text(encoding="utf-8")
        routes = conf.split("map $uri $log_route_class {")[1].split("}")[0]
        self.assertEqual(set(re.findall(r"\s(\w+);", routes)), events.ROUTES)

    def test_allowlist_and_timezone(self):
        for (action, status), reasons in events.REASONS.items():
            for reason in reasons:
                _, data = events.project(line(timestamp="2026-12-23T19:00:00+07:00",
                                              reason=reason, action=action, status=status))
                self.assertEqual(data, dict(timestamp="2026-12-23T12:00:00+00:00",
                                            reason=reason, action=action, status=status, route_class="main"))

    def test_no_inference_from_http(self):
        for action in ("pass", "not_evaluated"):
            self.assertIsNone(events.project(line(action=action)))

    def test_invalid_and_restricted(self):
        for row in (line(schema_version=1), line(schema_version=3.0), line(reason="private"),
                    line(route_class="private"), line(status=429), line(status=403.0),
                    line(timestamp="2026-04-01T00:00:00"), b"{}", b'{"action":0,"action":1}'):
            with self.assertRaises((ValueError, KeyError)):
                events.project(row)

    def test_safe_filters(self):
        self.assertEqual(panels.event_target()["maxLines"], 50)
        self.assertIn("ip_blacklist_auto", panels.event_target("block", "ip_blacklist")["expr"])
        for bad in ('x" | json', "unknown", ".*"):
            with self.assertRaises(ValueError):
                panels.event_target(reason=bad)
            with self.assertRaises(ValueError):
                panels.event_target(action=bad)


class Delivery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.cursor = self.folder / "cursor.json"
        self.records = []
        self.reader = events.Reader(self.folder, self.cursor, self.records.extend)
        self.addCleanup(self.reader.close)
        self.path = self.reader.path
        self.path.write_bytes(line())
        self.assertFalse(self.reader.poll())

    def append(self, raw):
        with self.path.open("ab") as file:
            file.write(raw)

    def test_redaction_same_second_and_restart(self):
        row = line()
        self.append(row + row)
        self.reader.poll()
        self.assertEqual(len(self.records), 2)
        self.assertNotEqual(self.records[0][0], self.records[1][0])
        self.assertNotIn("private", str(self.records) + self.cursor.read_text())
        self.reader.close()
        self.assertFalse(self.reader.poll())
        self.assertEqual(len(self.records), 2)

    def test_retry_only_after_ack(self):
        self.append(line())
        before = self.cursor.read_bytes()
        with patch.object(self.reader, "send", side_effect=OSError) as send:
            with self.assertRaises(OSError):
                self.reader.poll()
        self.assertEqual(before, self.cursor.read_bytes())
        self.reader.poll()
        self.assertEqual(send.call_args.args[0], self.records)

    def test_fragment_and_malformed(self):
        self.append(b"bad\n" + b"x" * 20000 + b"\n" + line(reason="private") + line()[:-1])
        self.reader.poll()
        self.assertEqual(self.records, [])
        self.append(b"\n")
        self.reader.poll()
        self.assertEqual(len(self.records), 1)

    def test_truncate(self):
        self.path.write_bytes(b"")
        self.reader.poll()
        self.append(line())
        self.reader.poll()
        self.assertEqual(len(self.records), 1)

    @unittest.skipIf(events.os.name == "nt", "Windows locks open files. Run this test on Linux.")
    def test_rotation_and_late_write(self):
        old = self.path.with_suffix(".rotated")
        self.path.rename(old)
        self.path.write_bytes(line())
        with patch.object(events.time, "monotonic", side_effect=[1, 3, 14]):
            self.reader.poll()
            with old.open("ab") as stream:
                stream.write(line())
            self.reader.poll()
            self.reader.poll()
            self.reader.poll()
            self.reader.poll()
        self.assertEqual(len(self.records), 2)


class Alerts(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.rule = dict(labels=dict(project="asg", service="gateway", severity="warning"),
                         annotations={"__dashboardUid__": "asg-security-overview", "__panelId__": "3"},
                         state="inactive", health="ok", lastEvaluation=self.now.isoformat())
        self.payload = {"status": "success", "data": {"groups": [{"interval": 60, "rules": [self.rule]}]}}

    def status(self):
        return panels.readiness(self.payload, self.now)["status"]

    def test_not_configured(self):
        self.rule["labels"]["project"] = "other"
        self.assertEqual(self.status(), "Not configured")
        self.assertEqual(panels.alert_options()["alertInstanceLabelFilter"], '{project="asg"}')

    def test_no_false_green_placeholder(self):
        self.assertEqual(panels.alert_panel({})["options"]["content"], "Unknown")
        self.assertEqual(panels.alert_panel({"status": "Not configured"})["options"]["content"],
                         "Not configured")
        self.assertEqual(panels.alert_panel(panels.readiness(self.payload, self.now))["type"], "alertlist")

    def test_inactive_pending_and_firing(self):
        self.assertEqual(self.status(), "No active alerts")
        for state in ("pending", "firing"):
            self.rule["state"] = state
            self.assertEqual(self.status(), "Active alerts")

    def test_missing_source(self):
        for data in (None, {}, {"status": "error"}, {"status": "success", "data": {"groups": None}}):
            self.assertEqual(panels.readiness(data)["status"], "Unknown")

    def test_stale_paused_error_or_unlinked(self):
        for changes in (dict(health="error"), dict(health="nodata"), dict(isPaused=True),
                        dict(lastEvaluation=(self.now - timedelta(minutes=4)).isoformat()),
                        dict(annotations={}), dict(state="unknown")):
            with patch.dict(self.rule, changes):
                self.assertEqual(self.status(), "Unknown")
