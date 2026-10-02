"""Tests for API edge protections and the async job endpoint."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from trustmesh.api import create_app
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.store import Database


def _client(tmp_path: Path, name: str = "sec") -> TestClient:
    db = Database(url=f"sqlite:///{tmp_path / f'{name}.db'}")
    return TestClient(create_app(db=db, synchronous=True))


def test_api_key_required_when_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRUSTMESH_API_KEY", "secret-key")
    client = _client(tmp_path, "auth")

    # health is exempt
    assert client.get("/healthz").status_code == 200
    # a protected route without a key is rejected
    assert client.get("/environments/ghost").status_code == 401
    # with the key it passes auth (and then 404s for the missing env)
    ok = client.get("/environments/ghost", headers={"X-API-Key": "secret-key"})
    assert ok.status_code == 404
    # bearer form also works
    bearer = client.get(
        "/environments/ghost", headers={"Authorization": "Bearer secret-key"}
    )
    assert bearer.status_code == 404


def test_rate_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTMESH_RATE_LIMIT", "2")
    monkeypatch.setenv("TRUSTMESH_RATE_WINDOW", "60")
    client = _client(tmp_path, "rate")

    assert client.get("/environments/ghost").status_code == 404
    assert client.get("/environments/ghost").status_code == 404
    throttled = client.get("/environments/ghost")
    assert throttled.status_code == 429
    assert "Retry-After" in throttled.headers
    # exempt paths are never rate limited
    assert client.get("/healthz").status_code == 200


def test_body_size_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTMESH_MAX_BODY_BYTES", "100")
    client = _client(tmp_path, "body")
    env = build_starter_org().model_dump(mode="json", exclude_none=True)
    assert client.post("/environments", json=env).status_code == 413


def test_entity_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTMESH_MAX_ENTITIES", "1")
    client = _client(tmp_path, "ent")
    env = build_starter_org().model_dump(mode="json", exclude_none=True)
    assert client.post("/environments", json=env).status_code == 413


@pytest.mark.parametrize("kind", ["analyze", "graph", "report"])
def test_async_job_kinds(tmp_path: Path, kind: str) -> None:
    client = _client(tmp_path, f"job-{kind}")
    env = build_starter_org().model_dump(mode="json", exclude_none=True)
    client.post("/environments", json=env)

    queued = client.post("/environments/starter-org/jobs", json={"kind": kind})
    assert queued.status_code == 202
    run_id = queued.json()["run_id"]

    run = client.get(f"/runs/{run_id}").json()
    assert run["status"] == "completed"
    result = run["findings"]
    if kind == "analyze":
        assert result["findings"]
    elif kind == "graph":
        assert result["graph"]["nodes"]
    else:
        assert result["statements"] is not None


def test_unknown_job_kind_is_422(tmp_path: Path) -> None:
    client = _client(tmp_path, "badkind")
    env = build_starter_org().model_dump(mode="json", exclude_none=True)
    client.post("/environments", json=env)
    bad = client.post("/environments/starter-org/jobs", json={"kind": "wat"})
    assert bad.status_code == 422
