"""Gunicorn logging policy shared by local and production deployments."""

from docappsystem.logging_privacy import build_logging_config


# Gateway owns request-level telemetry. Do not duplicate raw HTTP access logs.
accesslog = None
errorlog = "-"
loglevel = "info"
logconfig_dict = build_logging_config()
