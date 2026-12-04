"""Structured logging for ActionGuard. Owner: M1.

One JSON object per line on stderr (what Cloud Run and Cloud Logging parse natively). The level comes from
``ACTIONGUARD_LOG_LEVEL`` (default INFO). Extra fields passed with ``extra={"fields": {...}}`` are merged
into the JSON object.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from typing import Any

_RESERVED = "fields"


class JsonFormatter(logging.Formatter):
    """Format a log record as one JSON line with ``severity`` (Cloud Logging's key) and ``message``."""

    def format(self, record: logging.LogRecord) -> str:
        """Render the record, its structured fields and any exception as JSON."""
        payload: dict[str, Any] = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)) + f".{int(record.msecs):03d}Z",
            "severity": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        fields = getattr(record, _RESERVED, None)
        if isinstance(fields, dict):
            payload.update(fields)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str, ensure_ascii=False)


def configure_logging(level: str | None = None) -> logging.Logger:
    """Install the JSON handler on the ``actionguard`` logger (idempotent).

    Args:
        level: A logging level name; defaults to ``ACTIONGUARD_LOG_LEVEL`` or INFO.

    Returns:
        The configured ``actionguard`` logger.
    """
    name = (level or os.environ.get("ACTIONGUARD_LOG_LEVEL") or "INFO").upper()
    logger = logging.getLogger("actionguard")
    logger.setLevel(getattr(logging, name, logging.INFO))
    if not any(getattr(h, "_actionguard", False) for h in logger.handlers):
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(JsonFormatter())
        handler._actionguard = True  # type: ignore[attr-defined]
        logger.addHandler(handler)
    logger.propagate = False
    return logger


def get_logger(name: str) -> logging.Logger:
    """A child of the ``actionguard`` logger, e.g. ``get_logger("audit")``."""
    return logging.getLogger(f"actionguard.{name}")
