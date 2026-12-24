"""Release gates against synthetic Grafana responses. No credentials or network."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from urllib.parse import parse_qs, urlsplit

import verify
from datetime import datetime, timezone
from grafana_rules import profile


class Monitoring(unittest.TestCase):
    def setUp(self):
        self.config = {"health": "https://host.internal", "website": "https://probe.internal", "events": True}
        self.marker = "1750000000000000000"
        self.paths = []
        self.dashboards = {d["uid"]: d for _, d in verify.render_profile.dashboards(self.config)}
        self.rules = profile("123")["groups"][0]["rules"]
        for rule in self.rules:
            rule.update(folderUID="asg-operations", ruleGroup="asg-production", isPaused=False)
        self.contact = dict(name="ASG Telegram", type="telegram", uid="asg-telegram", disableResolveMessage=False)
        self.state = "inactive"

    def test_alerts(self):
        self.state = "firing"
        verify.check_operations(self.fetch)
        self.contact["disableResolveMessage"] = True
        with self.assertRaises(verify.CheckFailed):
            verify.check_operations(self.fetch)
        self.contact["disableResolveMessage"] = False
        self.rules[0]["isPaused"] = True
        with self.assertRaises(verify.CheckFailed):
            verify.check_operations(self.fetch)
        self.rules.pop(0)
        with self.assertRaises(verify.CheckFailed):
            verify.check_operations(self.fetch)

    def test_panel_filter(self):
        panel = self.dashboards["asg-security-overview"]["panels"][7]
        self.assertEqual(panel["type"], "alertlist")
        panel["options"]["alertInstanceLabelFilter"] = ""
        with self.assertRaises(verify.CheckFailed):
            verify.check_dashboards(self.fetch, self.config)

    def fetch(self, path):
        self.paths.append(path)
        if path == "/api/v1/provisioning/alert-rules":
            return json.dumps(self.rules)
        if path == "/api/v1/provisioning/contact-points":
            return json.dumps([self.contact])
        if path == "/api/prometheus/grafana/api/v1/rules":
            rows = [dict(r, health="ok", state=self.state, lastEvaluation=datetime.now(timezone.utc).isoformat())
                    for r in self.rules]
            return json.dumps(dict(status="success", data=dict(groups=[
                dict(name="asg-production", interval=30, rules=rows)])))
        if path == "/api/datasources":
            return json.dumps([{"uid": "asg-prometheus", "type": "prometheus"},
                               {"uid": "asg-cloudwatch", "type": "cloudwatch"}] + [
                {"uid": "asg-"+k, "url": v, "type": "loki" if k == "events" else "prometheus"}
                for k, v in self.config.items()])
        if path.startswith("/api/dashboards/uid/"):
            return json.dumps({"dashboard": self.dashboards[path.split("/")[-1]]})
        if "/loki/" in path:
            return json.dumps({"status": "success", "data": {"result": [
                {"values": [[self.marker, self.marker]]}]}})
        return json.dumps({"status": "success", "data": {"resultType": "vector",
                                                           "result": [{"value": [100, "1"]}]}})

    def test_enabled_sources(self):
        verify.verify(self.fetch, self.config, self.marker, 100)
        queries = [parse_qs(urlsplit(p).query)["query"][0] for p in self.paths if "query?" in p]
        self.assertEqual(len(queries), 8)
        for expected in ("asg_website_checked_timestamp_seconds", "asg_redis_checked_timestamp_seconds",
                         "asg:container:fresh", "asg:services:healthy", "asg:host:memory_percent"):
            self.assertTrue(any(expected in expr for expr in queries))

    def test_base_has_no_optional_dependencies(self):
        self.dashboards = {d["uid"]: d for _, d in verify.render_profile.generate.dashboards()}
        verify.verify(self.fetch, {}, "", 100)
        self.assertEqual(sum("/proxy/" in path for path in self.paths), 1)

    def test_stale_layout(self):
        with self.assertRaises(verify.CheckFailed):
            verify.verify(self.fetch, {}, "", 100)

    def test_incident_diagnostics(self):
        rows = json.loads(self.fetch("/api/datasources"))
        for missing in rows:
            with self.assertRaisesRegex(verify.CheckFailed, "Missing Grafana datasource UID: "+missing["uid"]):
                verify.verify(lambda _: json.dumps([r for r in rows if r != missing]), self.config, "", 0)
        del self.dashboards["asg-security-overview"]["panels"]
        with self.assertRaisesRegex(verify.CheckFailed, "asg-security-overview: missing field 'panels'"):
            verify.verify(self.fetch, self.config, "", 0)

    def test_invalid_scrape_results(self):
        one = {"value": [100, "1"]}
        for rows in ([], [one, one], [{"value": [100, "0"]}], [{"value": [100, "NaN"]}]):
            with self.subTest(rows=rows), self.assertRaises(verify.CheckFailed):
                verify.query(lambda _: json.dumps({"status": "success", "data": {
                    "resultType": "vector", "result": rows}}), "asg-health", "up")

    def test_missing_or_previous_canary(self):
        for marker in ("", "1750000000000000001"):
            with self.assertRaises(verify.CheckFailed):
                verify.check_events(self.fetch, marker)

    @unittest.skipUnless(os.name == "posix", "Linux token file metadata")
    def test_token_permissions(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "viewer"
            path.write_text("fixture\n")
            path.chmod(0o600)
            self.assertEqual(verify.viewer(path), "fixture")
            alias = path.with_suffix(".link")
            alias.symlink_to(path)
            with self.assertRaises(verify.CheckFailed):
                verify.viewer(alias)
            path.chmod(0o644)
            with self.assertRaises(verify.CheckFailed):
                verify.viewer(path)
