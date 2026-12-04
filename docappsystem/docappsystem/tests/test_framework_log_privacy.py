"""Framework logging privacy contracts using only synthetic canaries."""

import io
import json
import logging
import subprocess
import sys
import unittest
from unittest.mock import patch

from docappsystem.logging_privacy import PrivacyFormatter, PrivacyStreamHandler, build_logging_config


CANARY = "ASG_PRIVATE_CANARY_2026\nFORGED_LOG_LINE"
EXPECTED_KEYS = {"timestamp", "level", "component", "event", "status", "has_exception"}


class FrameworkLogPrivacyTests(unittest.TestCase):
    def make_record(self, name, message=CANARY, args=(), status=None, exc_info=None):
        record = logging.LogRecord(
            name, logging.ERROR, CANARY, 1, message, args, exc_info,
            func=CANARY, sinfo=CANARY,
        )
        record.status_code = status
        record.request = {"secret": CANARY}
        record.sql = CANARY
        record.params = [CANARY]
        return record

    def decode(self, output):
        self.assertNotIn("ASG_PRIVATE_CANARY_2026", output)
        self.assertNotIn("FORGED_LOG_LINE", output)
        self.assertEqual(len(output.splitlines()), 1)
        result = json.loads(output)
        self.assertEqual(set(result), EXPECTED_KEYS)
        return result

    def test_request_path_args_and_traceback_are_not_serialized(self):
        try:
            raise ValueError(CANARY)
        except ValueError:
            record = self.make_record("django.request", "%s", (CANARY,), 500, sys.exc_info())

        data = self.decode(PrivacyFormatter().format(record))
        self.assertEqual(data["component"], "django_request")
        self.assertEqual(data["status"], 500)
        self.assertTrue(data["has_exception"])
        self.assertEqual(record.getMessage(), CANARY)
        self.assertIsNotNone(record.exc_info)

    def test_security_categories_are_fixed(self):
        for name, event in (
            ("django.security.csrf", "csrf_rejected"),
            ("django.security.DisallowedHost", "host_rejected"),
            ("django.security." + CANARY, "security_event"),
        ):
            with self.subTest(event=event):
                data = self.decode(PrivacyFormatter().format(self.make_record(name, status=403)))
                self.assertEqual(data["event"], event)
                self.assertEqual(data["status"], 403)

    def test_accounting_event_preserved_without_raw_message(self):
        record = self.make_record("docappsystem.views", "[LOGIN_ACCOUNTING] Admission failed")
        data = self.decode(PrivacyFormatter().format(record))
        self.assertEqual(data["event"], "accounting_admission_failed")
        record = self.make_record("docappsystem.docviews", "Appointment listing unavailable")
        data = self.decode(PrivacyFormatter().format(record))
        self.assertEqual(data["event"], "appointment_listing_unavailable")

    def test_unknown_message_and_logger_name_are_not_exported(self):
        record = self.make_record(CANARY)
        data = self.decode(PrivacyFormatter().format(record))
        self.assertEqual(data["component"], "external")
        self.assertEqual(data["event"], "library_event")

    def test_malformed_status_is_null(self):
        for status in (CANARY, True, 99, 600, 403.0, None):
            with self.subTest(status=status):
                data = self.decode(PrivacyFormatter().format(self.make_record("django.request", status=status)))
                self.assertIsNone(data["status"])

    def test_message_object_is_not_rendered(self):
        class Unrenderable:
            def __str__(self):
                raise AssertionError("raw message must not be rendered")

        record = self.make_record("django.request", Unrenderable())
        self.decode(PrivacyFormatter().format(record))

    def test_stream_failure_does_not_print_raw_record(self):
        closed_stream = io.StringIO()
        closed_stream.close()
        handler = PrivacyStreamHandler(closed_stream)
        handler.setFormatter(PrivacyFormatter())
        output = io.StringIO()

        with patch("sys.stderr", output):
            handler.emit(self.make_record("django.request"))

        self.assertEqual(output.getvalue(), "[ASG_LOGGING] Operational log emission failed\n")
        handler.close()

    def test_configured_sinks_in_isolated_process(self):
        script = """
import logging
from logging.config import dictConfig
from docappsystem.logging_privacy import build_logging_config
from docappsystem import gunicorn_config
assert gunicorn_config.accesslog is None
dictConfig(build_logging_config())
secret = 'ASG_PRIVATE_CANARY_2026\\nFORGED_LOG_LINE'
logging.getLogger('django.request').error('%s', secret, extra={'status_code': 503})
logging.getLogger('django.security.DisallowedHost').error(secret)
logging.getLogger('django.server').warning(secret)
logging.getLogger('django.db.backends').debug(secret)
logging.getLogger('django.db.backends.schema').debug(secret)
logging.getLogger('gunicorn.access').info(secret)
logging.getLogger('gunicorn.error').error(secret)
logging.getLogger('docappsystem.views').error('[LOGIN_ACCOUNTING] Finalization failed')
logging.getLogger('unconfigured.library').warning(secret)
"""
        result = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True, check=True, timeout=10,
        )
        self.assertEqual(result.stdout, "")
        rows = [self.decode(line) for line in result.stderr.splitlines()]
        self.assertEqual([row["event"] for row in rows], [
            "request_event", "host_rejected", "request_event", "server_event",
            "accounting_finalization_failed", "library_event",
        ])
        self.assertEqual(rows[0]["status"], 503)

    def test_config_has_explicit_django_and_gunicorn_sinks(self):
        loggers = build_logging_config()["loggers"]
        for name in ("django", "django.server", "django.request", "django.security", "gunicorn.error"):
            self.assertEqual(loggers[name]["handlers"], ["console"])
            self.assertFalse(loggers[name]["propagate"])
        self.assertEqual(loggers["gunicorn.access"]["handlers"], ["null"])
        self.assertEqual(loggers["django.db.backends"]["level"], "WARNING")
        self.assertEqual(loggers["django.db.backends.schema"]["level"], "WARNING")

    def test_django_log_response_uses_configured_privacy_handler(self):
        from django.http import HttpResponseServerError
        from django.test import RequestFactory
        from django.utils.log import log_response

        logger = logging.getLogger("django.request")
        self.assertEqual(len(logger.handlers), 1)
        handler = logger.handlers[0]
        self.assertIsInstance(handler, PrivacyStreamHandler)
        self.assertIsInstance(handler.formatter, PrivacyFormatter)
        stream = io.StringIO()
        request = RequestFactory().get("/ASG_PRIVATE_CANARY_2026/")

        with patch.object(handler, "stream", stream):
            log_response(
                "Internal Server Error: %s", request.path,
                response=HttpResponseServerError(), request=request, logger=logger,
            )

        data = self.decode(stream.getvalue())
        self.assertEqual(data["event"], "request_event")
        self.assertEqual(data["status"], 500)

    def test_django_csrf_rejection_uses_configured_privacy_handler(self):
        from django.test import Client, override_settings

        logger = logging.getLogger("django.security")
        self.assertEqual(len(logger.handlers), 1)
        handler = logger.handlers[0]
        stream = io.StringIO()

        with override_settings(ALLOWED_HOSTS=["testserver"], DEBUG=False):
            with patch.object(handler, "stream", stream):
                response = Client(enforce_csrf_checks=True).post(
                    "/doLogin/", {"email": "ASG_PRIVATE_CANARY_2026@example.invalid"},
                    secure=True, HTTP_ORIGIN="https://ASG_PRIVATE_CANARY_2026.invalid",
                )

        self.assertEqual(response.status_code, 403)
        rows = [self.decode(line) for line in stream.getvalue().splitlines()]
        csrf = [row for row in rows if row["event"] == "csrf_rejected"]
        self.assertEqual(len(csrf), 1)
        self.assertEqual(csrf[0]["status"], 403)
