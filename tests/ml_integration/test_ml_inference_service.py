import json
import math
import os
from pathlib import Path
import sys
import threading
import unittest
import urllib.error
import urllib.request

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from ml.inference.app import MODEL_DIR, serve_stdlib
from ml.inference.predictor import FrozenModelV3Predictor

EXPECTED_V3_FREEZE_SHA = "a6447c7e6ddd45c8153d689962cae760bc148c550cec7c9c0ed43cf9520ad349"
V3_EVAL_PATH = Path(os.getenv(
    "ASG_TEST_EVALUATION_FILE",
    r"D:\ASG-Benchmark\P2.3\public-datasets\cse-cic-ids2018\processed\external-arrival-v1\evaluation-v3\evaluation.json"
))


class TestMLInferenceServiceV3(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.predictor = FrozenModelV3Predictor(MODEL_DIR, expected_freeze_sha256=EXPECTED_V3_FREEZE_SHA)

    def test_loads_frozen_v3_and_verifies_sha256(self):
        self.assertEqual(self.predictor.freeze_sha256, EXPECTED_V3_FREEZE_SHA)

    def test_rejects_tampered_freeze_sha(self):
        with self.assertRaises(ValueError):
            FrozenModelV3Predictor(MODEL_DIR, expected_freeze_sha256="0" * 64)

    def test_exact_parity_with_v3_evaluation_58_windows(self):
        eval_doc = json.loads(V3_EVAL_PATH.read_bytes())
        decisions = eval_doc["decisions"]
        self.assertEqual(len(decisions), 58)
        for row in decisions:
            arr = row["arrival"]
            res_list = self.predictor.predict({"arrival": arr})
            self.assertEqual(res_list["status"], "ok")
            self.assertAlmostEqual(res_list["if_score"], row["scaled_if_score"], places=12)
            self.assertAlmostEqual(res_list["rate_score"], row["rate_guard_score"], places=12)
            self.assertEqual(res_list["anomaly"], row["v3_hybrid_alert"])

            named_payload = {
                "requests_per_10s": arr[0],
                "requests_per_60s": arr[1],
                "avg_interarrival_ms": arr[2],
                "interarrival_std_ms": arr[3],
            }
            res_named = self.predictor.predict(named_payload)
            self.assertEqual(res_named["anomaly"], row["v3_hybrid_alert"])
            self.assertAlmostEqual(res_named["if_score"], row["scaled_if_score"], places=12)

    def test_schema_guardrails_abstention(self):
        bad_payloads = [
            {},
            {"requests_per_10s": 1, "requests_per_60s": 2, "avg_interarrival_ms": 100.0},
            {"arrival": [1, 2, 3]},
            {"arrival": [1, 2, -5.0, 0.0]},
            {"arrival": [1, 2, float("nan"), 0.0]},
            {"arrival": [1, 2, float("inf"), 0.0]},
            {"arrival": [True, 2, 100.0, 10.0]},
            {"arrival": ["1", 2, 100.0, 10.0]},
        ]
        for payload in bad_payloads:
            res = self.predictor.predict(payload)
            self.assertEqual(res["status"], "abstention", msg=f"Failed for {payload}")
            self.assertFalse(res["anomaly"])
            self.assertIsNone(res["if_score"])
            self.assertIsNone(res["rate_score"])

    def test_http_service_health_and_predict(self):
        server = serve_stdlib("127.0.0.1", 0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                health = json.loads(resp.read())
                self.assertEqual(health["status"], "ok")
                self.assertEqual(health["model_version"], "p3-benign-run-v3")
                self.assertEqual(health["freeze_sha256"], EXPECTED_V3_FREEZE_SHA)

            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/predict",
                data=json.dumps({"arrival": [0, 8, 5710.14, 208.86]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                pred = json.loads(resp.read())
                self.assertEqual(pred["status"], "ok")
                self.assertFalse(pred["anomaly"])
                self.assertTrue(math.isfinite(pred["latency_ms"]))

            bad_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/predict",
                data=b"{invalid_json",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad_req, timeout=5)
            self.assertEqual(ctx.exception.code, 400)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
