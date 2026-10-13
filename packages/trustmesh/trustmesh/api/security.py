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
- ``TRUSTMESH_API_KEYS``       multi-tenant form: ``key1:tenantA,key2:tenantB``. Each
                              key authenticates and selects its tenant, so one
                              tenant can never see another's environments or runs.
- ``TRUSTMESH_MAX_BODY_BYTES`` reject requests whose body exceeds this (default 5 MB).
- ``TRUSTMESH_RATE_LIMIT``     max requests per window per client IP (default 240).
- ``TRUSTMESH_RATE_WINDOW``    the window in seconds (default 60).

When no keys are configured the service is open and every request is attributed to
the ``default`` tenant, which keeps local use and the test suite unchanged.
"""

from __future__ import annotations

import os
import time
from collections import defaultdict, deque

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

EXEMPT_PATHS = frozenset({"/healthz", "/metrics"})
DEFAULT_TENANT = "default"


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ[name])
    except (KeyError, ValueError):
        return default


def _parse_api_keys() -> dict[str, str]:
    """Build a ``key -> tenant`` map from the environment.

    ``TRUSTMESH_API_KEYS`` is ``key1:tenantA,key2:tenantB``; the single-key
    ``TRUSTMESH_API_KEY`` maps to the default tenant. An empty map means the
    service is open.
    """

    keys: dict[str, str] = {}
    multi = os.environ.get("TRUSTMESH_API_KEYS", "")
    for pair in multi.split(","):
        pair = pair.strip()
        if not pair:
            continue
        key, _, tenant = pair.partition(":")
        key = key.strip()
        if key:
            keys[key] = tenant.strip() or DEFAULT_TENANT
    single = os.environ.get("TRUSTMESH_API_KEY")
    if single:
        keys.setdefault(single, DEFAULT_TENANT)
    return keys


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


class TenantAuthMiddleware(BaseHTTPMiddleware):
    """Authenticate by API key and attach the caller's tenant to the request.

    With a non-empty key map, a valid key is required on every non-exempt request
    (401 otherwise) and ``request.state.tenant`` is set to that key's tenant. With
    an empty map the service is open and every request is the default tenant.
    """

    def __init__(self, app: object, keys: dict[str, str]) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self.keys = keys

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        request.state.tenant = DEFAULT_TENANT
        if request.method == "OPTIONS" or request.url.path in EXEMPT_PATHS:
            return await call_next(request)
        if not self.keys:
            return await call_next(request)
        provided = request.headers.get("x-api-key")
        if provided is None:
            auth = request.headers.get("authorization", "")
            if auth.lower().startswith("bearer "):
                provided = auth[7:]
        tenant = self.keys.get(provided or "")
        if tenant is None:
            return JSONResponse({"detail": "invalid or missing API key"}, status_code=401)
        request.state.tenant = tenant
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

    # Always install the tenant middleware so request.state.tenant is set; it only
    # enforces authentication when keys are configured.
    app.add_middleware(TenantAuthMiddleware, keys=_parse_api_keys())
    app.add_middleware(
        BodySizeLimitMiddleware,
        max_bytes=_env_int("TRUSTMESH_MAX_BODY_BYTES", 5_000_000),
    )
    app.add_middleware(
        RateLimitMiddleware,
        limit=_env_int("TRUSTMESH_RATE_LIMIT", 240),
        window=_env_int("TRUSTMESH_RATE_WINDOW", 60),
    )
