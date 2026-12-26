"""
logxal Agent — Structured JSON Logging

Sets up structlog for consistent, machine-parseable JSON logging.
Sensitive values (tokens, passwords) are automatically scrubbed.
"""

from __future__ import annotations

import logging
import sys

import structlog


from utils.redactor import scrub_secrets


SENSITIVE_KEYS = frozenset({
    "server_token", "token", "password", "secret",
    "key", "credential", "api_key", "authorization",
})

_SCRUB_STRING_FIELDS = frozenset({"error", "stderr", "stdout", "body", "message"})


def _scrub_sensitive(
    logger: structlog.types.WrappedLogger,
    method_name: str,
    event_dict: structlog.types.EventDict,
) -> structlog.types.EventDict:
    """Remove sensitive values and scrub embedded credentials from log output."""
    for k in list(event_dict.keys()):
        kl = k.lower()
        if kl in SENSITIVE_KEYS:
            event_dict[k] = "***REDACTED***"
        elif kl in _SCRUB_STRING_FIELDS and isinstance(event_dict[k], str) and event_dict[k]:
            event_dict[k] = scrub_secrets(event_dict[k], strip_ansi=False)
    return event_dict


def setup_logging(debug: bool = False) -> None:
    """Configure structlog with JSON rendering."""
    log_level = logging.DEBUG if debug else logging.INFO

    # Configure stdlib logging (for third-party libraries)
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=log_level,
    )

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.stdlib.filter_by_level,
            structlog.stdlib.add_logger_name,
            structlog.stdlib.add_log_level,
            structlog.stdlib.PositionalArgumentsFormatter(),
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.UnicodeDecoder(),
            _scrub_sensitive,
            structlog.processors.JSONRenderer(),
        ],
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    """Get a named logger instance."""
    return structlog.get_logger(name)
