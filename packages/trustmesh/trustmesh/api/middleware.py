"""Cross-cutting HTTP middleware: request ids, access logs, metrics, audit, headers.

These are the production hygiene layers that make the service observable and
operable: every request gets a correlation id (echoed as ``X-Request-ID`` and bound
to the structured logs), a latency metric, an access log line, an audit record,
and a set of conservative security response headers.
"""

from __future__ import annotations

import time
import uuid
from typing import Any

import structlog
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from trustmesh.api.ui import is_public_ui_path
from trustmesh.obs.metrics import (
    AUDIT_WRITE_ERRORS,
    HTTP_IN_FLIGHT,
    HTTP_LATENCY,
    HTTP_REQUESTS,
)

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "X-XSS-Protection": "0",
    "Cache-Control": "no-store",
}

# Ops endpoints are polled constantly by probes and scrapers; auditing them would
# drown the trail. They are also exempt from authentication.
AUDIT_EXEMPT_PATHS = frozenset({"/healthz", "/readyz", "/metrics", "/version"})

log = structlog.get_logger("trustmesh.http")


def _route_template(request: Request) -> str:
    """The matched route template (low cardinality), or the raw path."""

    route = request.scope.get("route")
    path_format = getattr(route, "path", None)
    return path_format or request.url.path


class ObservabilityMiddleware(BaseHTTPMiddleware):
    """Assign a request id, record metrics and latency, log, and audit."""

    def __init__(self, app: object, audit: bool = True) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self.audit = audit

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex
        request_id = request_id[:64]
        request.state.request_id = request_id
        structlog.contextvars.bind_contextvars(request_id=request_id)

        start = time.perf_counter()
        status_code = 500
        HTTP_IN_FLIGHT.inc()
        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            elapsed = time.perf_counter() - start
            HTTP_IN_FLIGHT.dec()
            route = _route_template(request)
            HTTP_LATENCY.labels(request.method, route).observe(elapsed)
            HTTP_REQUESTS.labels(request.method, route, f"{status_code // 100}xx").inc()
            log.info(
                "http_request",
                method=request.method,
                route=route,
                status=status_code,
                duration_ms=round(elapsed * 1000, 2),
                tenant=getattr(request.state, "tenant", None),
                key_id=getattr(request.state, "key_id", None),
            )
            if self.audit and _auditable(request):
                await _audit(request, route, status_code, elapsed, request_id)
            structlog.contextvars.unbind_contextvars("request_id")


def _auditable(request: Request) -> bool:
    # Console static files are public and fetched on every page load; auditing
    # them would drown the trail like the ops endpoints would.
    path = request.url.path
    return (
        request.method != "OPTIONS"
        and path not in AUDIT_EXEMPT_PATHS
        and not is_public_ui_path(request.method, path)
    )


async def _audit(
    request: Request, route: str, status_code: int, elapsed: float, request_id: str
) -> None:
    """Persist the audit event; never let a failure here fail the request."""

    db = getattr(request.app.state, "db", None)
    if db is None:
        return
    from trustmesh.store import record_audit_event

    path_params: dict[str, Any] = request.scope.get("path_params") or {}
    environment_id = path_params.get("environment_id")
    client = request.client
    try:
        await run_in_threadpool(
            record_audit_event,
            db,
            tenant=getattr(request.state, "tenant", None) or "default",
            key_id=getattr(request.state, "key_id", None),
            method=request.method,
            route=route,
            status=status_code,
            environment_id=str(environment_id) if environment_id else None,
            request_id=request_id,
            client_ip=client.host if client else None,
            duration_ms=round(elapsed * 1000, 2),
        )
    except Exception as exc:
        AUDIT_WRITE_ERRORS.inc()
        log.error("audit_write_failed", error=str(exc), error_type=type(exc).__name__)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add conservative security headers to every response."""

    def __init__(self, app: object) -> None:
        super().__init__(app)  # type: ignore[arg-type]

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        response = await call_next(request)
        for header, value in _SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        request_id = getattr(request.state, "request_id", None)
        if request_id:
            response.headers.setdefault("X-Request-ID", request_id)
        return response
