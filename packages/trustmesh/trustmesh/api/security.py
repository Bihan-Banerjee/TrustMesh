"""Edge protections for the HTTP API: API-key auth, rate limiting, body-size limits.

Request order through these layers (outermost first)::

    BodySizeLimitMiddleware   413 on a declared or streamed body over the limit
    AuthRateLimitMiddleware   authenticate, then rate limit by key id (or IP)

Both are pure ASGI middlewares, so they see the raw byte stream (chunked bodies
included) and add no per-request task overhead.

Authentication (see :mod:`trustmesh.api.keys` for the key formats):

- With keys configured, every request except the ops endpoints (``/healthz``,
  ``/readyz``, ``/metrics``, ``/version``) and CORS preflight must present a key
  as ``X-API-Key`` or ``Authorization: Bearer <key>``; the key selects the tenant.
- Without keys the service is **open** and everything is the ``default`` tenant.
  This is deprecated in 1.x (a warning is logged at startup) unless
  ``TRUSTMESH_REQUIRE_AUTH=true``, in which case the service refuses to start.
  2.0.0 makes refusing the default.

Rate limiting happens *after* authentication, so limits are per key id, and a
client cannot mint new buckets by sending made-up keys: failed authentications
are counted per client IP (``TRUSTMESH_AUTH_FAILURE_LIMIT``) and answered with 429
once exceeded, which also stops online key guessing.

None of this replaces a gateway: for internet exposure, terminate TLS (ideally
mutual TLS) at a reverse proxy in front of the service. Run uvicorn with
``--proxy-headers --forwarded-allow-ips=<proxy>`` so the client IP is the real
one, not the proxy's.
"""

from __future__ import annotations

from typing import Any

from starlette.datastructures import Headers
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from trustmesh.api.keys import KeyRing, load_keyring
from trustmesh.api.ratelimit import MemoryRateLimiter, RateLimiter, RedisRateLimiter
from trustmesh.api.ui import is_public_ui_path
from trustmesh.config import Settings, get_settings
from trustmesh.obs.logging import get_logger
from trustmesh.obs.metrics import AUTH_FAILURES, BODY_TOO_LARGE, RATE_LIMITED

EXEMPT_PATHS = frozenset({"/healthz", "/readyz", "/metrics", "/version"})
DEFAULT_TENANT = "default"
# Audit-trail tenant for requests that failed authentication. Hashed-key tenant
# names must start with a letter or digit, so this cannot collide with them.
UNAUTHENTICATED_TENANT = "_unauthenticated"

log = get_logger("trustmesh.security")


class AuthConfigurationError(RuntimeError):
    """The service was asked to require authentication but has no keys."""


class BodyTooLarge(HTTPException):
    """Raised from ``receive`` once a streamed body passes the limit.

    It is an HTTPException so FastAPI's body parsing re-raises it unchanged
    (rather than turning it into a 400) and the app's error handler renders a
    problem+json 413.
    """

    def __init__(self) -> None:
        super().__init__(status_code=413, detail="request body too large")


def presented_key(headers: Headers) -> str | None:
    """The API key from ``X-API-Key`` or ``Authorization: Bearer``, if any."""

    key = headers.get("x-api-key")
    if key:
        return key.strip()
    auth = headers.get("authorization", "")
    if auth[:7].lower() == "bearer ":
        return auth[7:].strip() or None
    return None


def client_ip(scope: Scope) -> str:
    client = scope.get("client")
    return str(client[0]) if client else "unknown"


async def _reject(
    scope: Scope,
    send: Send,
    status: int,
    title: str,
    detail: str,
    headers: dict[str, str] | None = None,
) -> None:
    body: dict[str, Any] = {
        "type": "about:blank",
        "title": title,
        "status": status,
        "detail": detail,
    }
    request_id = scope.get("state", {}).get("request_id")
    if request_id:
        body["request_id"] = request_id
    response = JSONResponse(
        body, status_code=status, headers=headers, media_type="application/problem+json"
    )
    await response(scope, _noop_receive, send)


async def _noop_receive() -> Message:
    return {"type": "http.disconnect"}


class BodySizeLimitMiddleware:
    """Reject bodies over ``max_bytes`` (413), whether declared or streamed."""

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        declared = Headers(scope=scope).get("content-length")
        if declared is not None:
            try:
                too_big = int(declared) > self.max_bytes
            except ValueError:
                too_big = False
            if too_big:
                BODY_TOO_LARGE.inc()
                await _reject(
                    scope, send, 413, "payload too large", "request body too large"
                )
                return

        received = 0
        started = False

        async def guarded_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    BODY_TOO_LARGE.inc()
                    raise BodyTooLarge()
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, guarded_receive, tracking_send)
        except BodyTooLarge:
            # Reached only if nothing inside rendered the exception. Once a
            # response has started nothing more can be sent on this connection.
            if not started:
                await _reject(
                    scope, send, 413, "payload too large", "request body too large"
                )


class AuthRateLimitMiddleware:
    """Authenticate the caller, attach their tenant, then apply rate limits."""

    def __init__(
        self,
        app: ASGIApp,
        keyring: KeyRing,
        limiter: RateLimiter,
        auth_failure_limit: int,
    ) -> None:
        self.app = app
        self.keyring = keyring
        self.limiter = limiter
        self.auth_failure_limit = auth_failure_limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        state = scope.setdefault("state", {})
        state["tenant"] = DEFAULT_TENANT
        state["key_id"] = None
        if (
            scope["method"] == "OPTIONS"
            or scope["path"] in EXEMPT_PATHS
            or is_public_ui_path(scope["method"], scope["path"])
        ):
            await self.app(scope, receive, send)
            return

        ip = client_ip(scope)
        if self.keyring:
            key = self.keyring.authenticate(presented_key(Headers(scope=scope)))
            if key is None:
                AUTH_FAILURES.inc()
                state["tenant"] = UNAUTHENTICATED_TENANT
                allowed, retry_after = await self.limiter.hit(
                    f"authfail:{ip}", limit=self.auth_failure_limit
                )
                if not allowed:
                    RATE_LIMITED.labels("auth_failures").inc()
                    await _reject(
                        scope,
                        send,
                        429,
                        "too many requests",
                        "too many failed authentication attempts",
                        {"Retry-After": str(retry_after)},
                    )
                    return
                await _reject(
                    scope,
                    send,
                    401,
                    "unauthorized",
                    "invalid or missing API key",
                    {"WWW-Authenticate": 'Bearer realm="trustmesh"'},
                )
                return
            state["tenant"] = key.tenant
            state["key_id"] = key.key_id
            bucket = f"key:{key.key_id}"
        else:
            bucket = f"ip:{ip}"

        allowed, retry_after = await self.limiter.hit(bucket)
        if not allowed:
            RATE_LIMITED.labels("requests").inc()
            await _reject(
                scope,
                send,
                429,
                "too many requests",
                "rate limit exceeded",
                {"Retry-After": str(retry_after)},
            )
            return
        await self.app(scope, receive, send)


def build_limiter(settings: Settings) -> RateLimiter:
    """The configured rate limiter (memory by default, Redis when asked)."""

    if settings.rate_limit_backend == "redis":
        assert settings.redis_url  # enforced by Settings validation
        return RedisRateLimiter.from_url(
            settings.redis_url, settings.rate_limit, settings.rate_window
        )
    return MemoryRateLimiter(
        settings.rate_limit,
        settings.rate_window,
        max_buckets=settings.rate_limit_max_buckets,
    )


def check_auth_posture(keyring: KeyRing, settings: Settings, dev: bool = False) -> None:
    """Refuse or warn about the authentication configuration at startup."""

    if not keyring:
        if settings.require_auth and not dev:
            raise AuthConfigurationError(
                "TRUSTMESH_REQUIRE_AUTH is set but no API keys are configured. "
                "Create one with 'trustmesh keys generate --tenant <name>' and set "
                "TRUSTMESH_API_KEYS, or run 'trustmesh serve --dev' for local use."
            )
        if dev:
            log.warning(
                "api_open_dev_mode",
                message="development mode: the API accepts unauthenticated requests",
            )
        else:
            log.warning(
                "api_open_mode_deprecated",
                message=(
                    "no API keys configured: the API accepts unauthenticated requests. "
                    "This is deprecated and TrustMesh 2.0 will refuse to start. Set "
                    "TRUSTMESH_API_KEYS (see 'trustmesh keys generate') or "
                    "TRUSTMESH_REQUIRE_AUTH=true now."
                ),
            )
        return
    if keyring.plaintext_count:
        plaintext_ids = sorted(
            k.key_id for k in keyring.keys.values() if not k.hashed_in_config
        )
        log.warning(
            "api_plaintext_keys_deprecated",
            key_ids=plaintext_ids,
            message=(
                "plaintext API key entries are deprecated and rejected in 2.0. "
                "Replace each with its hashed form from 'trustmesh keys hash'."
            ),
        )


def install_security(
    app: object, settings: Settings | None = None, dev: bool = False
) -> RateLimiter:
    """Attach the security middlewares to ``app``; return the limiter to close.

    Starlette makes the last-added middleware outermost, so auth and rate limiting
    are added first (inner) and the body-size limit last (outer).
    """

    from fastapi import FastAPI

    assert isinstance(app, FastAPI)
    settings = settings or get_settings()
    keyring = load_keyring(settings)
    check_auth_posture(keyring, settings, dev=dev)
    limiter = build_limiter(settings)

    app.add_middleware(
        AuthRateLimitMiddleware,
        keyring=keyring,
        limiter=limiter,
        auth_failure_limit=settings.auth_failure_limit,
    )
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_body_bytes)
    app.state.keyring = keyring
    app.state.rate_limiter = limiter
    return limiter
