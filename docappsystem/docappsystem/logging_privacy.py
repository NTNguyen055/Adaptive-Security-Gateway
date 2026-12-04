"""Bounded application operational logs; independent of Gateway telemetry."""

import json
import logging
import sys
from datetime import datetime, timezone


# =============================================================================
# ALLOWLISTED EVENT CATEGORIES
# =============================================================================

_LEVELS = {
    logging.DEBUG: "DEBUG",
    logging.INFO: "INFO",
    logging.WARNING: "WARNING",
    logging.ERROR: "ERROR",
    logging.CRITICAL: "CRITICAL",
}

_ACCOUNTING_EVENTS = {
    "[LOGIN_ACCOUNTING] Missing trusted client IP": "accounting_missing_peer",
    "[LOGIN_ACCOUNTING] Admission failed": "accounting_admission_failed",
    "[LOGIN_ACCOUNTING] Unexpected admission state": "accounting_admission_unexpected",
    "[LOGIN_ACCOUNTING] Finalization failed": "accounting_finalization_failed",
    "[LOGIN_ACCOUNTING] Unexpected finalization": "accounting_finalization_unexpected",
}

_SECURITY_EVENTS = {
    "django.security.csrf": "csrf_rejected",
    "django.security.DisallowedHost": "host_rejected",
    "django.security.DisallowedRedirect": "redirect_rejected",
    "django.security.RequestDataTooBig": "request_data_too_big",
    "django.security.TooManyFieldsSent": "too_many_fields",
    "django.security.TooManyFilesSent": "too_many_files",
    "django.security.SuspiciousFileOperation": "file_operation_rejected",
}

_GUNICORN_EVENTS = {
    "Starting gunicorn %s": "server_starting",
    "Listening at: %s (%s)": "server_listening",
    "Using worker: %s": "worker_class_selected",
    "Booting worker with pid: %s": "worker_starting",
    "Worker exiting (pid: %s)": "worker_exiting",
    "Handling signal: %s": "server_signal",
}


def _category(record):
    name = record.name
    message = record.msg

    if name == "docappsystem.views" and type(message) is str and not record.args:
        return "application", _ACCOUNTING_EVENTS.get(message, "application_event")

    if name == "docappsystem.docviews" and type(message) is str and not record.args:
        if message == "Appointment listing unavailable":
            return "application", "appointment_listing_unavailable"

    if name == "dasapp" and type(message) is str and not record.args:
        if message == "JWT_SECRET_KEY unavailable in Django":
            return "application", "jwt_configuration_unavailable"

    if name in _SECURITY_EVENTS:
        return "django_security", _SECURITY_EVENTS[name]

    if name == "django.security" or name.startswith("django.security."):
        return "django_security", "security_event"

    if name == "django.request":
        return "django_request", "request_event"

    if name == "django.server":
        return "django_server", "request_event"

    if name == "django.db.backends" or name.startswith("django.db.backends."):
        return "django_database", "database_event"

    if name == "gunicorn.error":
        if type(message) is str:
            return "gunicorn", _GUNICORN_EVENTS.get(message, "server_event")
        return "gunicorn", "server_event"

    if name == "gunicorn.access":
        return "gunicorn", "access_event"

    if name == "django" or name.startswith("django."):
        return "django", "framework_event"

    if name in ("docappsystem", "dasapp") or name.startswith(("docappsystem.", "dasapp.")):
        return "application", "application_event"

    return "external", "library_event"


# =============================================================================
# FORMATTER AND HANDLER
# =============================================================================


class PrivacyFormatter(logging.Formatter):
    """Serialize only fixed categories and bounded metadata, never getMessage()."""

    def format(self, record):
        component, event = _category(record)
        status = getattr(record, "status_code", None)

        if type(status) is not int or not 100 <= status <= 599:
            status = None

        return json.dumps(
            {
                "timestamp": datetime.fromtimestamp(
                    record.created, timezone.utc
                ).isoformat(timespec="seconds"),
                "level": _LEVELS.get(record.levelno, "UNKNOWN"),
                "component": component,
                "event": event,
                "status": status,
                "has_exception": bool(record.exc_info),
            },
            ensure_ascii=True,
            separators=(",", ":"),
        )


class PrivacyStreamHandler(logging.StreamHandler):
    """Avoid logging.handleError printing raw message/args on stream failure."""

    def handleError(self, record):
        try:
            sys.stderr.write("[ASG_LOGGING] Operational log emission failed\n")
        except (OSError, ValueError, AttributeError):
            pass


# =============================================================================
# SHARED DJANGO / GUNICORN LOGGING CONFIGURATION
# =============================================================================


def build_logging_config():
    def console(level):
        return {"handlers": ["console"], "level": level, "propagate": False}

    return {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "privacy": {"()": PrivacyFormatter},
        },
        "handlers": {
            "console": {
                "()": PrivacyStreamHandler,
                "formatter": "privacy",
                "stream": "ext://sys.stderr",
            },
            "null": {"class": "logging.NullHandler"},
        },
        "loggers": {
            "django": console("INFO"),
            "django.server": console("INFO"),
            "django.request": console("WARNING"),
            "django.security": console("WARNING"),
            "django.db.backends": console("WARNING"),
            "django.db.backends.schema": console("WARNING"),
            "docappsystem": console("INFO"),
            "dasapp": console("INFO"),
            "gunicorn.error": console("INFO"),
            "gunicorn.access": {
                "handlers": ["null"],
                "level": "INFO",
                "propagate": False,
            },
        },
        "root": {"handlers": ["console"], "level": "INFO"},
    }
