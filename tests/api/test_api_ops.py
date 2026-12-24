"""Operational hardening: readiness, version, headers, problem+json, pagination,
and per-key rate limiting."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from trustmesh.api import create_app
from trustmesh.api.keys import config_entry
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.store import Database


def _client(tmp_path: Path, name: str = "ops") -> TestClient:
    db = Database(url=f"sqlite:///{tmp_path / f'{name}.db'}")
    return TestClient(create_app(db=db, synchronous=True))


def test_readyz_checks_the_database(tmp_path: Path) -> None:
    client = _client(tmp_path, "ready")
    response = client.get("/readyz")
    assert response.status_code == 200
    assert response.json()["status"] == "ready"


def test_version_reports_backend(tmp_path: Path) -> None:
    client = _client(tmp_path, "ver")
    body = client.get("/version").json()
    assert "matcher_backend" in body
    # Must be the single-source version, never stale editable-install metadata.
    from trustmesh import __version__

    assert body["version"] == __version__


def test_request_id_and_security_headers(tmp_path: Path) -> None:
    client = _client(tmp_path, "hdr")
    response = client.get("/healthz")
    assert response.headers.get("X-Request-ID")
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"


def test_request_id_is_echoed_when_supplied(tmp_path: Path) -> None:
    client = _client(tmp_path, "rid")
    response = client.get("/healthz", headers={"X-Request-ID": "trace-123"})
    assert response.headers.get("X-Request-ID") == "trace-123"


def test_errors_are_problem_json(tmp_path: Path) -> None:
    client = _client(tmp_path, "prob")
    response = client.get("/environments/ghost")
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("application/problem+json")
    body = response.json()
    assert body["status"] == 404
    assert "title" in body
    assert "request_id" in body


def test_environment_list_pagination(tmp_path: Path) -> None:
    client = _client(tmp_path, "page")
    env = build_starter_org().model_dump(mode="json", exclude_none=True)
    client.post("/environments", json=env)
    second = {**env, "environment_id": "starter-org-2"}
    client.post("/environments", json=second)

    body = client.get("/environments", params={"limit": 1, "offset": 0}).json()
    assert body["total"] == 2
    assert len(body["environments"]) == 1
    assert body["limit"] == 1


def test_rate_limit_is_per_api_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(
        "TRUSTMESH_API_KEYS",
        f"{config_entry('k1', 'tenant-a')},{config_entry('k2', 'tenant-b')}",
    )
    monkeypatch.setenv("TRUSTMESH_RATE_LIMIT", "2")
    monkeypatch.setenv("TRUSTMESH_RATE_WINDOW", "60")
    client = _client(tmp_path, "rlkey")

    a = {"X-API-Key": "k1"}
    b = {"X-API-Key": "k2"}
    assert client.get("/environments/ghost", headers=a).status_code == 404
    assert client.get("/environments/ghost", headers=a).status_code == 404
    assert client.get("/environments/ghost", headers=a).status_code == 429
    # A different key has its own budget.
    assert client.get("/environments/ghost", headers=b).status_code == 404
