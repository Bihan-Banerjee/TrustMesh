"""End-to-end API tests using a synchronous runner and an isolated database."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from trustmesh.api import create_app
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.store import Database


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    db = Database(url=f"sqlite:///{tmp_path / 'api.db'}")
    app = create_app(db=db, synchronous=True)
    return TestClient(app)


def test_healthz(client: TestClient) -> None:
    assert client.get("/healthz").json() == {"status": "ok"}


def test_metrics_endpoint(client: TestClient) -> None:
    response = client.get("/metrics")
    assert response.status_code == 200
    assert "trustmesh_analysis_seconds" in response.text


def test_submit_analyze_and_poll(client: TestClient) -> None:
    env = build_starter_org().model_dump(mode="json", exclude_none=True)
    created = client.post("/environments", json=env)
    assert created.status_code == 200
    assert created.json()["identities"] == 4

    queued = client.post("/environments/starter-org/analyze")
    assert queued.status_code == 202
    run_id = queued.json()["run_id"]

    run = client.get(f"/runs/{run_id}").json()
    # The synchronous runner completes before the response returns.
    assert run["status"] == "completed"
    assert run["findings"]["findings"]
    assert run["findings"]["findings"][0]["severity"] == "critical"


def test_graph_tile_endpoint(client: TestClient) -> None:
    env = build_starter_org().model_dump(mode="json", exclude_none=True)
    client.post("/environments", json=env)
    tile = client.get("/environments/starter-org/graph/tile?limit=1000").json()
    assert tile["meta"]["tiled"] is False
    assert tile["meta"]["shown"] == tile["meta"]["total_nodes"]

    focused = client.get(
        "/environments/starter-org/graph/tile",
        params={"focus": "arn:aws:iam::111122223333:user/alice", "limit": 3},
    ).json()
    assert focused["meta"]["shown"] <= 3
    assert any(n["key"].endswith("user/alice") for n in focused["nodes"])


def test_remediate_endpoint(client: TestClient) -> None:
    env = build_starter_org().model_dump(mode="json", exclude_none=True)
    client.post("/environments", json=env)
    plan = client.post("/environments/starter-org/remediate").json()
    assert plan["initial_paths"] == 6
    assert plan["final_paths"] == 0
    assert plan["reduction_pct"] == 100.0
    assert plan["edits"]


def test_analyze_unknown_environment_is_404(client: TestClient) -> None:
    assert client.post("/environments/ghost/analyze").status_code == 404
