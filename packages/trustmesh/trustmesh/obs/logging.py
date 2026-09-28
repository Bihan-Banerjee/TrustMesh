"""Structured logging setup.

Uses structlog to emit JSON logs with a consistent shape, so analysis runs can be
correlated by run id and shipped to any log backend. Configuration is idempotent
so importing this from the API, the worker, or a test does not double-configure.
"""

from __future__ import annotations

import logging
from typing import Any

import structlog

_configured = False


def configure_logging(level: str = "INFO") -> None:
    """Configure structlog and the stdlib root logger once, as JSON."""

    global _configured
    if _configured:
        return
    logging.basicConfig(format="%(message)s", level=getattr(logging, level, logging.INFO))
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(
            getattr(logging, level, logging.INFO)
        ),
        cache_logger_on_first_use=True,
    )
    _configured = True


def get_logger(name: str = "trustmesh", **initial: Any) -> Any:
    """Return a bound structlog logger, configuring logging on first use."""

    if not _configured:
        configure_logging()
    return structlog.get_logger(name).bind(**initial)
