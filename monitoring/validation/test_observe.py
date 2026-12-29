import datetime
import json
from pathlib import Path
import tempfile
import unittest

from observe import run
from summarize import summarize


class ContinuityTests(unittest.TestCase):
    def rows(self):
        clock = [0]

        def sleep(delay):
            clock[0] += delay

        def collect():
            utc = datetime.datetime.fromtimestamp(clock[0], datetime.timezone.utc)
            return dict(utc=utc.isoformat(), errors=[], up=1, mode=1, uptime_s=clock[0],
                        scrapes_ok_10m=40, scrapes_total_10m=40, adaptive_total=0,
                        gateway_started="first", decisions_allow=1, predict_total=2,
                        state_processed=1, application_total=2)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "samples.jsonl"
            run(path, lambda: clock[0], sleep, collect)
            with self.assertRaises(FileExistsError):
                run(path, lambda: clock[0], sleep, collect)
            return [json.loads(line) for line in path.read_text().splitlines()]

    def test_bounded_schedule(self):
        rows = self.rows()
        self.assertEqual(len(rows), 433)
        self.assertTrue(summarize(rows)["continuity"]["complete_72h"])

    def test_breaks(self):
        for change in (dict(gateway_started="other"), dict(scrapes_ok_10m=39),
                       dict(errors=["failed"]), dict(adaptive_total=1), dict(mode=2),
                       dict(predict_total=0), dict(up=0), dict(uptime_s=0)):
            rows = self.rows()
            rows[216].update(change)
            report = summarize(rows)["continuity"]
            self.assertFalse(report["complete_72h"])
            self.assertLessEqual(report["longest_shadow_seconds"], 36*3600)

    def test_gap(self):
        rows = self.rows()
        del rows[216]
        self.assertEqual(summarize(rows)["continuity"]["breaks"], [[216, "gap_or_reset"]])
