"""Multi-cloud report builder and the /clouds/{cloud}/report API endpoint."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from trustmesh.api import create_app
from trustmesh.cloud import build_cloud_report, score_cloud
from trustmesh.store import Database

AZURE_EXPORT = {
    "subscription_id": "s1",
    "role_definitions": [
        {
            "id": "uaa",
            "name": "UserAccessAdmin",
            "actions": ["Microsoft.Authorization/*"],
            "not_actions": [],
        }
    ],
    "principals": [{"id": "u1", "name": "attacker", "type": "User"}],
    "role_assignments": [
        {"principal_id": "u1", "role_definition_id": "uaa", "scope": "/subscriptions/s1"}
    ],
}

GCP_EXPORT = {
    "project_id": "p",
    "service_accounts": ["admin-sa@p.iam.gserviceaccount.com"],
    "bindings": [
        {
            "role": "roles/owner",
            "members": ["serviceAccount:admin-sa@p.iam.gserviceaccount.com"],
        },
        {
            "role": "roles/iam.serviceAccountTokenCreator",
            "members": ["user:a@x.com"],
            "resource": "serviceAccount:admin-sa@p.iam.gserviceaccount.com",
        },
    ],
}


def test_azure_report_is_measured_and_complete() -> None:
    report = build_cloud_report("azure", AZURE_EXPORT)
    assert report["cloud"] == "azure"
    assert report["findings"]
    assert report["graph"]["nodes"]
    rem = report["remediation"]
    assert rem["initial_paths"] >= 1
    # Removing the enabling assignment eliminates the escalation.
    assert rem["final_paths"] == 0
    assert rem["reduction_pct"] == 100.0
    assert rem["steps"]


def test_gcp_report_is_measured_and_complete() -> None:
    report = build_cloud_report("gcp", GCP_EXPORT)
    assert report["cloud"] == "gcp"
    assert report["findings"]
    assert report["remediation"]["final_paths"] == 0


def test_score_cloud_rejects_unknown_cloud() -> None:
    with pytest.raises(ValueError):
        score_cloud("aws", {})


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    db = Database(url=f"sqlite:///{tmp_path / 'cloud.db'}")
    return TestClient(create_app(db=db, synchronous=True))


def test_cloud_report_endpoints(client: TestClient) -> None:
    az = client.post("/clouds/azure/report", json=AZURE_EXPORT)
    assert az.status_code == 200
    assert az.json()["findings"]

    gc = client.post("/clouds/gcp/report", json=GCP_EXPORT)
    assert gc.status_code == 200
    assert gc.json()["findings"]

    bad = client.post("/clouds/aws/report", json={})
    assert bad.status_code == 404


def test_grants_whose_removal_does_not_help_are_skipped() -> None:
    import json

    scenario = Path(__file__).parents[2] / "scenarios" / "gcp-iam" / "export.json"
    export = json.loads(scenario.read_text(encoding="utf-8"))
    rem = build_cloud_report("gcp", export)["remediation"]
    # Four grants back the findings; one of them does not reduce the count alone.
    assert (rem["initial_paths"], rem["final_paths"]) == (4, 1)
    assert [step["paths_after"] for step in rem["steps"]] == [3, 2, 1]
