"""Offline tests. No production requests and no Docker socket required."""
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import collect as c


def samples(lines):
    data = {key: float(value) for key, value in (line.split() for line in lines)}
    assert len(data) == len(lines)
    return data


class Website(unittest.TestCase):
    def probe(self, status=200, body=b"<title>Doctor Appointment System</title>",
              content="text/html", error=None):
        with patch.object(c, "HTTPSConnection") as client:
            conn = client.return_value
            conn.request.side_effect = error
            response = conn.getresponse.return_value
            response.status = status
            response.read.return_value = body
            response.headers.get_content_type.return_value = content
            data = samples(c.website(homepage=True))
            self.assertEqual(client.call_args.args, ("asg-datn.duckdns.org",))
            ctx = client.call_args.kwargs["context"]
            self.assertTrue(ctx.check_hostname)
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertEqual(conn.request.call_args.args, ("GET", "/"))
            self.assertEqual(conn.request.call_count, 1)
            conn.close.assert_called_once()
            self.assertEqual(sum(v for k, v in data.items() if k.startswith("asg_website_result")), 1)
            return data

    def test_title_and_status(self):
        result = self.probe()
        self.assertEqual(result["asg_website_success"], 1)
        self.assertEqual(result["asg_website_http_status_code"], 200)
        self.assertGreater(result["asg_website_checked_timestamp_seconds"], 0)

    def test_no_redirect_or_false_success(self):
        for args in (dict(status=301), dict(status=503), dict(content="text/plain"),
                     dict(body=b"Doctor Appointment System"), dict(body=b"<title>Error</title>"),
                     dict(body=b"<title>Doctor Appointment System</title>" + b"." * 524288)):
            with self.subTest(args=list(args)):
                self.assertEqual(self.probe(**args)["asg_website_success"], 0)

    def test_transport_failures(self):
        for exc, reason in ((socket.gaierror(), "dns"), (ssl.SSLCertVerificationError(), "tls"),
                            (TimeoutError(), "timeout"), (ConnectionRefusedError(), "connection")):
            data = self.probe(error=exc)
            self.assertEqual(data[f'asg_website_result{{result="{reason}"}}'], 1)
            self.assertEqual(data["asg_website_http_status_code"], 0)

    def test_scheduled_readiness(self):
        good = b'{"status":"healthy","checks":{"db":"ok","cache":"ok"}}'
        for code, body, mime, expected in [
            (200, good, "application/json", 1), (302, good, "application/json", 0),
            (503, good, "application/json", 0), (200, good, "text/html", 0),
            (200, good.replace(b"ok", b"miss"), "application/json", 0),
            (200, good.replace(b'"db"', b'"db":"error","db"'), "application/json", 0),
            (200, good + b" " * 4096, "application/json", 0),
            (200, b'{"status":"healthy"}', "application/json", 0),
            (200, b"\xff", "application/json", 0),
        ]:
            with self.subTest(code=code, expected=expected), patch.object(c, "HTTPSConnection") as client:
                conn = client.return_value
                response = conn.getresponse.return_value
                response.status = code
                response.headers.get_content_type.return_value = mime
                response.read.return_value = body
                result = samples(c.website())
                self.assertEqual(result["asg_website_success"], expected)
                self.assertEqual(conn.request.call_count, 1)
                self.assertEqual(conn.request.call_args.args, ("GET", "/health/"))
                self.assertEqual(client.call_args.kwargs["context"].verify_mode, ssl.CERT_REQUIRED)
                conn.close.assert_called_once()


class Services(unittest.TestCase):
    def setUp(self):
        self.rows = {}
        for name in c.CONTAINERS.values():
            self.rows[name] = dict(status="running", started="2026-12-23T07:00:00Z",
                                   ip="172.20.0.8", health={"Status": "healthy", "Log": [
                                       {"End": "2026-12-23T07:53:52.949426833Z", "ExitCode": 0,
                                        "Output": "private details"}]})
        self.gateway = self.rows["openresty_gateway"]["health"]["Log"][0]
        self.gateway["Output"] = '{"status":"healthy","checks":{"db":"ok","cache":"ok"}}'

    def collect(self, error=None):
        with patch.object(c.time, "time", return_value=c.epoch("2026-12-23T07:54:00Z")), \
             patch.object(c, "inspect_services", return_value=self.rows, side_effect=error), \
             patch.object(c, "ml_ready", return_value=1):
            lines = c.services()
            self.assertNotIn("private", str(lines))
            data = samples(lines)
            self.assertEqual(sum(k.startswith("asg_service_health{") for k in data), 5)
            return data

    def test_five_services_and_cache_separate(self):
        data = self.collect()
        for service in ("gateway", "django", "redis", "mysql", "ml"):
            self.assertEqual(data[f'asg_service_health{{service="{service}"}}'], 1)
        self.assertEqual(data['asg_dependency_health{service="cache"}'], 1)

    def test_503_without_body(self):
        self.gateway.update(ExitCode=22, Output="")
        data = self.collect()
        self.assertEqual(data['asg_service_health{service="gateway"}'], 0)
        self.assertEqual(data['asg_service_health{service="mysql"}'], -1)
        self.assertEqual(data['asg_service_health{service="django"}'], 1)

    def test_db_error_does_not_mark_redis_down(self):
        self.gateway.update(ExitCode=22, Output='{"checks":{"db":"error: private","cache":"ok"}}')
        data = self.collect()
        self.assertEqual(data['asg_service_health{service="mysql"}'], 0)
        self.assertEqual(data['asg_service_health{service="redis"}'], 1)

    def test_missing_redis_and_stopped_django(self):
        del self.rows["docapp_redis"]
        self.rows["docapp_django"]["status"] = "exited"
        data = self.collect()
        self.assertEqual(data["asg_services_inventory_complete"], 0)
        self.assertEqual(data['asg_service_health{service="redis"}'], -1)
        self.assertEqual(data['asg_service_health{service="django"}'], 0)

    def test_stale_future_or_invalid(self):
        for stamp in ("2026-12-23T07:50:00Z", "2026-12-23T07:55:00Z", "bad"):
            self.gateway["End"] = stamp
            data = self.collect()
            self.assertEqual(data['asg_service_health{service="gateway"}'], -1)
            self.assertEqual(data['asg_service_health{service="mysql"}'], -1)

    def test_recreated_or_starting(self):
        self.rows["docapp_redis"]["started"] = "2026-12-23T07:53:59Z"
        self.rows["docapp_django"]["health"]["Status"] = "starting"
        data = self.collect()
        for service in ("redis", "django"):
            self.assertEqual(data[f'asg_service_health{{service="{service}"}}'], -1)

    def test_no_docker_access(self):
        data = self.collect(subprocess.TimeoutExpired("docker", 5))
        self.assertEqual(data["asg_services_inventory_complete"], 0)
        self.assertEqual(sum(v for k, v in data.items() if k.startswith("asg_service_health{")), -5)

    def test_docker_partial_results(self):
        result = SimpleNamespace(stdout=b'{"name":"/docapp_redis"}\ninvalid\n', returncode=1)
        with patch.object(c.subprocess, "run", return_value=result) as run:
            self.assertEqual(list(c.inspect_services()), ["docapp_redis"])
            args = run.call_args.args[0]
            self.assertIn("inspect", args)
            self.assertNotIn(".Config", c.FORMAT)
            self.assertEqual(args[-6:], list(c.MONITORED.values()))

    def test_ml_only_reads_health_and_checks_version(self):
        with patch.object(c, "HTTPConnection") as client:
            self.assertEqual(c.ml_ready("127.0.0.1"), -1)
            client.assert_not_called()
            conn = client.return_value
            response = conn.getresponse.return_value
            response.status = 200
            for version, expected in ((c.MODEL, 1), ("wrong", 0)):
                response.read.return_value = json.dumps(dict(status="ok", model_version=version))
                self.assertEqual(c.ml_ready("172.20.0.9"), expected)
            conn.request.side_effect = TimeoutError()
            self.assertEqual(c.ml_ready("172.20.0.9"), 0)
            for call in conn.request.call_args_list:
                self.assertEqual(call.args, ("GET", "/health"))

    def test_atomic_replace(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            target = directory / "asg_services.prom"
            c.publish(directory, "services", ["asg_services_inventory_complete 1"])
            with patch.object(c.os, "replace", side_effect=OSError()):
                with self.assertRaises(OSError):
                    c.publish(directory, "services", ["asg_services_inventory_complete 0"])
            self.assertEqual(list(directory.iterdir()), [target])
            self.assertTrue(target.read_bytes().endswith(b"asg_services_inventory_complete 1\n"))
            self.assertNotIn(b"\r", target.read_bytes())


if __name__ == "__main__":
    unittest.main()
