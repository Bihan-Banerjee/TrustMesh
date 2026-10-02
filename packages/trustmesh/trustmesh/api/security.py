"""Edge protections for the HTTP API: API-key auth, body-size limits, and rate
limiting.

All three are configured from the environment and are safe defaults for a locally
run service. None of them replace a real gateway: for internet exposure, terminate
TLS (and ideally mutual TLS) at a reverse proxy in front of this app. These
middlewares exist so the service is not defenceless if it is reachable.

Environment variables:

- ``TRUSTMESH_API_KEY``        if set, every request (except ``/healthz`` and
                              ``/metrics``) must present it as ``X-API-Key`` or
                              ``Authorization: Bearer <key>``. Unset means open.
- ``TRUSTMESH_MAX_BODY_BYTES`` reject requests whose body exceeds this (default 5 MB).
- ``TRUSTMESH_RATE_LIMIT``     max requests per window per client IP (default 240).
- ``TRUSTMESH_RATE_WINDOW``    the window in seconds (default 60).
"""

from __future__ import annotations

import os
import time
from collections import defaultdict, deque

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

EXEMPT_PATHS = frozenset({"/healthz", "/metrics"})


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ[name])
    except (KeyError, ValueError):
        return default


class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    """Reject requests whose declared body is larger than ``max_bytes`` (413)."""

    def __init__(self, app: object, max_bytes: int) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self.max_bytes = max_bytes

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > self.max_bytes:
                    return JSONResponse(
                        {"detail": "request body too large"}, status_code=413
                    )
            except ValueError:
                pass
        return await call_next(request)


class ApiKeyMiddleware(BaseHTTPMiddleware):
    """Require a shared API key on every non-exempt request (401 if missing)."""

    def __init__(self, app: object, api_key: str) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self.api_key = api_key

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        if request.method == "OPTIONS" or request.url.path in EXEMPT_PATHS:
            return await call_next(request)
        provided = request.headers.get("x-api-key")
        if provided is None:
            auth = request.headers.get("authorization", "")
            if auth.lower().startswith("bearer "):
                provided = auth[7:]
        if provided != self.api_key:
            return JSONResponse({"detail": "invalid or missing API key"}, status_code=401)
        return await call_next(request)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """A sliding-window rate limit per client IP (429 when exceeded)."""

    def __init__(self, app: object, limit: int, window: int) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self.limit = limit
        self.window = window
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        if request.url.path in EXEMPT_PATHS:
            return await call_next(request)
        client = request.client.host if request.client else "unknown"
        now = time.monotonic()
        hits = self._hits[client]
        while hits and hits[0] <= now - self.window:
            hits.popleft()
        if len(hits) >= self.limit:
            retry_after = max(1, int(self.window - (now - hits[0])))
            return JSONResponse(
                {"detail": "rate limit exceeded"},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
        hits.append(now)
        return await call_next(request)


def install_security(app: object) -> None:
    """Attach the security middlewares to ``app`` from environment configuration.

    Added innermost-first so the final request order is CORS, rate limit, body
    size, then API key (CORS is added last by the caller, making it outermost).
    """

    from fastapi import FastAPI

    assert isinstance(app, FastAPI)

    api_key = os.environ.get("TRUSTMESH_API_KEY")
    if api_key:
        app.add_middleware(ApiKeyMiddleware, api_key=api_key)
    app.add_middleware(
        BodySizeLimitMiddleware,
        max_bytes=_env_int("TRUSTMESH_MAX_BODY_BYTES", 5_000_000),
    )
    app.add_middleware(
        RateLimitMiddleware,
        limit=_env_int("TRUSTMESH_RATE_LIMIT", 240),
        window=_env_int("TRUSTMESH_RATE_WINDOW", 60),
    )
