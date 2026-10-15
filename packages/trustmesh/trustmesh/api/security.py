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

import time
from collections import defaultdict, deque

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from trustmesh.config import get_settings

EXEMPT_PATHS = frozenset({"/healthz", "/readyz", "/metrics", "/version"})
DEFAULT_TENANT = "default"


def _parse_api_keys() -> dict[str, str]:
    """The ``key -> tenant`` map from settings (see :meth:`Settings.api_key_map`)."""

    return get_settings().api_key_map()


def _client_bucket(request: Request) -> str:
    """Rate-limit bucket: the presented API key when there is one, else the IP."""

    key = request.headers.get("x-api-key")
    if key is None:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            key = auth[7:]
    if key:
        return f"key:{key}"
    return f"ip:{request.client.host}" if request.client else "ip:unknown"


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
        client = _client_bucket(request)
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
    settings = get_settings()

    # Always install the tenant middleware so request.state.tenant is set; it only
    # enforces authentication when keys are configured.
    app.add_middleware(TenantAuthMiddleware, keys=settings.api_key_map())
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_body_bytes)
    app.add_middleware(
        RateLimitMiddleware,
        limit=settings.rate_limit,
        window=settings.rate_window,
    )
