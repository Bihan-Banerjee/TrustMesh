"""Cross-cutting HTTP middleware: request ids, access logs, metrics, headers.

These are the production hygiene layers that make the service observable and
operable: every request gets a correlation id (echoed as ``X-Request-ID`` and bound
to the structured logs), a latency metric, an access log line, and a set of
conservative security response headers.
"""

from __future__ import annotations

import time
import uuid

import structlog
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from trustmesh.obs.metrics import HTTP_IN_FLIGHT, HTTP_LATENCY, HTTP_REQUESTS

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "X-XSS-Protection": "0",
    "Cache-Control": "no-store",
}

log = structlog.get_logger("trustmesh.http")


def _route_template(request: Request) -> str:
    """The matched route template (low cardinality), or the raw path."""

    route = request.scope.get("route")
    path_format = getattr(route, "path", None)
    return path_format or request.url.path


class ObservabilityMiddleware(BaseHTTPMiddleware):
    """Assign a request id, record metrics and latency, and emit an access log."""

    def __init__(self, app: object) -> None:
        super().__init__(app)  # type: ignore[arg-type]

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex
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
            )
            structlog.contextvars.unbind_contextvars("request_id")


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
