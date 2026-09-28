"""Test the timeline API endpoint."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from trustmesh.api import create_app
from trustmesh.store import Database


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    db = Database(url=f"sqlite:///{tmp_path / 'tl.db'}")
    return TestClient(create_app(db=db, synchronous=True))


def test_timeline_endpoint(client: TestClient) -> None:
    response = client.get("/timelines/starter-org")
    assert response.status_code == 200
    body = response.json()
    assert body["scenario"] == "starter-org"
    paths = [point["escalation_paths"] for point in body["points"]]
    assert paths == sorted(paths)
    assert paths[-1] == 5


def test_timeline_unknown_scenario_is_404(client: TestClient) -> None:
    assert client.get("/timelines/nope").status_code == 404
