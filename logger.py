"""
logger.py — Structured Logging Setup
=====================================
JSON-formatted logging for production visibility.
تسجيل منظم بتنسيق JSON لسهولة المراقبة في الإنتاج

Usage:
    from logger import setup_logging, get_logger
    setup_logging()
    logger = get_logger(__name__)
    logger.info("Invoice created", extra={"invoice_id": "INV-000001"})
"""

from __future__ import annotations

import json
import logging
import sys
import time
import uuid
from typing import Any, Dict, Optional


# ---------------------------------------------------------------------------
# JSON Formatter / منسق JSON
# ---------------------------------------------------------------------------

class JSONFormatter(logging.Formatter):
    """
    Format log records as JSON lines.
    Each line is a self-contained JSON object suitable for log aggregation.
    """

    def format(self, record: logging.LogRecord) -> str:
        log_obj: Dict[str, Any] = {
            "timestamp": self.formatTime(record),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        # Include pathname/line only in debug mode
        if record.levelno <= logging.DEBUG:
            log_obj["source"] = f"{record.pathname}:{record.lineno}"

        # Merge 'extra' fields passed via logger.info(..., extra={...})
        for key, value in record.__dict__.items():
            if key not in (
                "name", "msg", "args", "created", "levelname", "levelno",
                "pathname", "filename", "module", "exc_info", "exc_text",
                "stack_info", "lineno", "funcName", "msecs", "relativeCreated",
                "thread", "threadName", "processName", "process", "message",
                "asctime", "taskName",
            ):
                log_obj[key] = value

        # Include exception info if present
        if record.exc_info and record.exc_info[1] is not None:
            log_obj["exception"] = self.formatException(record.exc_info)

        return json.dumps(log_obj, ensure_ascii=False, default=str)


# ---------------------------------------------------------------------------
# Public API / الواجهة العامة
# ---------------------------------------------------------------------------

def setup_logging(
    level: str = "INFO",
    log_format: str = "json",
) -> None:
    """
    Configure root logger for the application.

    Args:
        level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL).
        log_format: 'json' for JSON lines, 'text' for human-readable.
    """
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))

    # Clear existing handlers to avoid duplicates on re-init
    for handler in root.handlers[:]:
        root.removeHandler(handler)

    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(root.level)

    if log_format == "json":
        handler.setFormatter(JSONFormatter())
    else:
        handler.setFormatter(
            logging.Formatter(
                "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
            )
        )

    root.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    """Get a named logger — الحصول على مسجل مسمى"""
    return logging.getLogger(name)


# ---------------------------------------------------------------------------
# Request/Response Logging Middleware Helper
# ---------------------------------------------------------------------------

class RequestLogHelper:
    """
    Helper for logging HTTP request/response cycles in FastAPI middleware.
    Generates a unique request ID and captures timing.
    """

    def __init__(self, logger: Optional[logging.Logger] = None):
        self.logger = logger or get_logger("zatca.api")

    def start_request(self, method: str, path: str, client: Optional[str] = None) -> str:
        """
        Call at the start of a request. Returns a request_id to pass to end_request.
        """
        request_id = str(uuid.uuid4())[:8]
        self.logger.info(
            "Request started",
            extra={
                "request_id": request_id,
                "method": method,
                "path": path,
                "client": client,
                "event": "request_start",
            },
        )
        # Store start time keyed by request_id
        self.logger.debug("timing_start", extra={"request_id": request_id, "start": time.time()})
        return request_id

    def end_request(
        self,
        request_id: str,
        status_code: int,
        duration_ms: Optional[float] = None,
        error: Optional[str] = None,
    ) -> None:
        """Call at the end of a request to log completion."""
        extra: Dict[str, Any] = {
            "request_id": request_id,
            "status_code": status_code,
            "event": "request_end",
        }
        if duration_ms is not None:
            extra["duration_ms"] = round(duration_ms, 2)
        if error:
            extra["error"] = error
            self.logger.error("Request failed", extra=extra)
        else:
            self.logger.info("Request completed", extra=extra)

    def log_zatca_call(
        self,
        endpoint: str,
        method: str = "POST",
        status_code: Optional[int] = None,
        error: Optional[str] = None,
        duration_ms: Optional[float] = None,
    ) -> None:
        """
        Log an outgoing ZATCA API call.
        """
        extra: Dict[str, Any] = {
            "event": "zatca_api_call",
            "zatca_endpoint": endpoint,
            "zatca_method": method,
        }
        if status_code is not None:
            extra["zatca_status"] = status_code
        if duration_ms is not None:
            extra["duration_ms"] = round(duration_ms, 2)

        if error:
            extra["error"] = error
            self.logger.error("ZATCA API call failed", extra=extra)
        else:
            self.logger.info("ZATCA API call succeeded", extra=extra)
