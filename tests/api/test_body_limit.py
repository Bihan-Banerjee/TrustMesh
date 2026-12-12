"""The body-size limit holds for declared and streamed (chunked) bodies."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from trustmesh.api import create_app
from trustmesh.api.security import BodySizeLimitMiddleware
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.store import Database


def _client(tmp_path: Path, name: str) -> TestClient:
    db = Database(url=f"sqlite:///{tmp_path / f'{name}.db'}")
    return TestClient(create_app(db=db, synchronous=True))


def test_chunked_body_over_limit_is_413(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRUSTMESH_MAX_BODY_BYTES", "200")
    client = _client(tmp_path, "chunked")
    payload = json.dumps(build_starter_org().model_dump(mode="json", exclude_none=True))

    def chunks() -> Iterator[bytes]:
        data = payload.encode()
        for start in range(0, len(data), 64):
            yield data[start : start + 64]

    response = client.post(
        "/environments", content=chunks(), headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 413
    assert response.headers["content-type"].startswith("application/problem+json")


def test_declared_body_over_limit_is_413(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRUSTMESH_MAX_BODY_BYTES", "100")
    client = _client(tmp_path, "declared")
    env = build_starter_org().model_dump(mode="json", exclude_none=True)
    assert client.post("/environments", json=env).status_code == 413


def test_body_under_limit_passes(tmp_path: Path) -> None:
    client = _client(tmp_path, "ok")
    env = build_starter_org().model_dump(mode="json", exclude_none=True)
    assert client.post("/environments", json=env).status_code == 200


def _drive(
    middleware: BodySizeLimitMiddleware, bodies: list[bytes]
) -> list[dict[str, Any]]:
    """Run the middleware on a raw ASGI request streamed as ``bodies`` chunks."""

    messages = [
        {"type": "http.request", "body": body, "more_body": index < len(bodies) - 1}
        for index, body in enumerate(bodies)
    ]
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return messages.pop(0)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": "/x", "headers": [], "state": {}}
    asyncio.run(middleware(scope, receive, send))  # type: ignore[arg-type]
    return sent


async def _echo_app(scope: Any, receive: Any, send: Any) -> None:
    """A plain ASGI app (no FastAPI) that reads the whole body, then answers."""

    total = 0
    more = True
    while more:
        message = await receive()
        total += len(message.get("body", b""))
        more = message.get("more_body", False)
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": str(total).encode()})


def test_raw_asgi_stream_is_counted_across_chunks() -> None:
    middleware = BodySizeLimitMiddleware(_echo_app, max_bytes=10)
    rejected = _drive(middleware, [b"aaaa", b"bbbb", b"cccc"])
    assert rejected[0]["status"] == 413

    accepted = _drive(
        BodySizeLimitMiddleware(_echo_app, max_bytes=12), [b"aaaa", b"bbbb", b"cccc"]
    )
    assert accepted[0]["status"] == 200
    assert accepted[1]["body"] == b"12"
