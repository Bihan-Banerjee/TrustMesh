"""Tests for the report aggregator and the report/graph API endpoints."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from trustmesh.api import create_app
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.reporting import build_report
from trustmesh.store import Database


def test_build_report_shape() -> None:
    report = build_report(build_starter_org())
    assert set(report) >= {
        "environment_id",
        "graph",
        "statements",
        "findings",
        "severity_counts",
        "sensitive_access",
        "remediation",
    }
    assert report["graph"]["nodes"]
    assert report["graph"]["edges"]
    assert report["findings"]
    assert report["remediation"]["reduction_pct"] == 100.0


def test_statements_cover_edge_provenance() -> None:
    report = build_report(build_starter_org())
    # Every granted_by reference on an edge should resolve to a statement body.
    for edge in report["graph"]["edges"]:
        for ref in edge["attributes"]["granted_by"]:
            key = f"{ref['policy_id']}#{ref['sid']}"
            assert key in report["statements"]


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    db = Database(url=f"sqlite:///{tmp_path / 'report.db'}")
    app = create_app(db=db, synchronous=True)
    client = TestClient(app)
    env = build_starter_org().model_dump(mode="json", exclude_none=True)
    client.post("/environments", json=env)
    return client


def test_report_endpoint(client: TestClient) -> None:
    response = client.get("/environments/starter-org/report")
    assert response.status_code == 200
    body = response.json()
    assert body["findings"][0]["severity"] == "critical"


def test_graph_endpoint(client: TestClient) -> None:
    response = client.get("/environments/starter-org/graph")
    assert response.status_code == 200
    body = response.json()
    assert {"nodes", "edges"} <= set(body)
