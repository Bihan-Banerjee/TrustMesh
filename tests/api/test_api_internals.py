"""ASGI-level behavior of the API's middleware and limiter, tested directly."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route

from trustmesh.api import middleware, security
from trustmesh.api.ratelimit import MemoryRateLimiter, RedisRateLimiter


def _http(headers: list[tuple[bytes, bytes]] | None = None) -> dict[str, Any]:
    return {"type": "http", "method": "POST", "path": "/", "headers": headers or []}


def test_the_rejection_receive_reports_a_disconnect() -> None:
    assert asyncio.run(security._noop_receive()) == {"type": "http.disconnect"}


def test_body_limits_with_odd_headers_and_messages() -> None:
    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    async def receive() -> dict[str, Any]:
        return {"type": "http.disconnect"}

    async def echo(scope: Any, receive_: Any, send_: Any) -> None:
        await receive_()  # a disconnect carries no body to count
        await send_({"type": "http.response.start", "status": 204, "headers": []})
        await send_({"type": "http.response.body", "body": b""})

    guard = security.BodySizeLimitMiddleware(echo, max_bytes=10)
    # A Content-Length that is not a number is left for the server to reject.
    asyncio.run(guard(_http([(b"content-length", b"lots")]), receive, send))
    assert sent[0]["status"] == 204


def test_an_oversized_stream_after_the_response_started_sends_nothing_more() -> None:
    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"x" * 64, "more_body": False}

    async def streams_first(scope: Any, receive_: Any, send_: Any) -> None:
        await send_({"type": "http.response.start", "status": 200, "headers": []})
        await receive_()

    guard = security.BodySizeLimitMiddleware(streams_first, max_bytes=10)
    asyncio.run(guard(_http(), receive, send))
    assert [m["type"] for m in sent] == ["http.response.start"]


def test_security_headers_without_a_request_id() -> None:
    app = Starlette(routes=[Route("/", lambda request: PlainTextResponse("ok"))])
    app.add_middleware(middleware.SecurityHeadersMiddleware)
    response = TestClient(app).get("/")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert "X-Request-ID" not in response.headers


def test_audit_without_a_database_is_skipped() -> None:
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace()))
    asyncio.run(middleware._audit(request, "/x", 200, 0.01, "rid"))  # type: ignore[arg-type]


def test_old_hits_leave_the_window() -> None:
    now = [0.0]
    limiter = MemoryRateLimiter(limit=2, window=10, clock=lambda: now[0])

    async def hit_at(when: float) -> bool:
        now[0] = when
        return (await limiter.hit("k"))[0]

    async def scenario() -> list[bool]:
        # The hit at 5 keeps the bucket alive through the sweep at 11, while the
        # hit at 0 has left the window and frees a slot.
        return [await hit_at(t) for t in (0.0, 5.0, 6.0, 11.0)]

    assert asyncio.run(scenario()) == [True, True, False, True]
    assert len(limiter) == 1


@pytest.mark.parametrize(
    "client",
    [
        SimpleNamespace(),  # nothing to close
        SimpleNamespace(close=lambda: None),  # a synchronous close
    ],
)
def test_closing_redis_clients_of_any_shape(client: Any) -> None:
    limiter = RedisRateLimiter(10, 60, client)
    asyncio.run(limiter.close())


def test_the_factory_entrypoints(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import runpy

    from uvicorn.importer import import_from_string

    import trustmesh.api as api

    monkeypatch.setenv("TRUSTMESH_DATABASE_URL", f"sqlite:///{tmp_path / 'f.db'}")
    monkeypatch.setenv("TRUSTMESH_REQUIRE_AUTH", "false")
    # The path the Dockerfile and the chart run is callable whatever is imported.
    factory = import_from_string("trustmesh.api.app:create_app")
    assert factory().title
    # The 1.x path works when it is resolved first, as uvicorn does in a fresh
    # process. Here the submodule is already imported, so run the package's
    # code in its own namespace rather than reloading (and rebinding) it.
    namespace = runpy.run_path(api.__file__)
    assert namespace["app"]().title


def test_the_deployments_use_the_unambiguous_factory() -> None:
    root = Path(__file__).parents[2]
    for path in ("infra/docker/Dockerfile", "infra/helm/templates/api-deployment.yaml"):
        text = (root / path).read_text(encoding="utf-8")
        assert "trustmesh.api.app:create_app" in text
        assert "trustmesh.api:app" not in text
