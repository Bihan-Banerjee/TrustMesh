"""Live Azure and GCP ingestion: the SDK-to-export transform, via a fake reader.

The real SdkAzureReader / SdkGcpReader call the cloud SDKs; the transform from their
responses into the analyzer's export shape is what has logic worth testing, so it is
exercised here with injected fake readers (no SDKs required).
"""

from __future__ import annotations

from typing import Any

import pytest
from typer.testing import CliRunner

from trustmesh.azure import score_azure
from trustmesh.cli.main import app
from trustmesh.gcp import score_gcp
from trustmesh.ingest.live_azure import ingest_azure_live
from trustmesh.ingest.live_gcp import ingest_gcp_live

runner = CliRunner()

_UAA_ID = "/subscriptions/s/providers/Microsoft.Authorization/roleDefinitions/uaa"


class FakeAzureReader:
    def role_definitions(self) -> list[dict[str, Any]]:
        return [
            {
                "id": _UAA_ID,
                "name": "UserAccessAdministrator",
                "actions": ["Microsoft.Authorization/*"],
                "not_actions": [],
                "data_actions": [],
                "not_data_actions": [],
            }
        ]

    def role_assignments(self) -> list[dict[str, Any]]:
        return [
            {
                "principal_id": "p1",
                "role_definition_id": _UAA_ID,
                "scope": "/subscriptions/s",
                "principal_type": "User",
            }
        ]


def test_azure_live_transform_analyzes() -> None:
    export = ingest_azure_live("s", reader=FakeAzureReader())
    assert export["subscription_id"] == "s"
    assert len(export["principals"]) == 1
    assert export["principals"][0]["id"] == "p1"

    _, scored = score_azure(export)
    assert any(s.path.source_id == "p1" for s in scored)


class FakeGcpReader:
    def project_bindings(self) -> list[dict[str, Any]]:
        return [
            {
                "role": "roles/owner",
                "members": ["serviceAccount:admin-sa@p.iam.gserviceaccount.com"],
            }
        ]

    def service_accounts(self) -> list[str]:
        return ["admin-sa@p.iam.gserviceaccount.com"]

    def service_account_bindings(self, email: str) -> list[dict[str, Any]]:
        if "admin-sa" in email:
            return [
                {
                    "role": "roles/iam.serviceAccountTokenCreator",
                    "members": ["user:a@x.com"],
                }
            ]
        return []

    def custom_roles(self) -> list[dict[str, Any]]:
        return []


def test_gcp_live_transform_analyzes() -> None:
    export = ingest_gcp_live("p", reader=FakeGcpReader())
    assert export["project_id"] == "p"
    # The per-service-account policy becomes an SA-scoped binding.
    assert any(
        str(b.get("resource", "")).startswith("serviceAccount:")
        for b in export["bindings"]
    )

    _, scored = score_gcp(export)
    assert any(s.path.source_id == "user:a@x.com" for s in scored)


def test_cli_ingest_azure_live(monkeypatch: pytest.MonkeyPatch) -> None:
    export = ingest_azure_live("s", reader=FakeAzureReader())
    monkeypatch.setattr(
        "trustmesh.ingest.live_azure.ingest_azure_live", lambda sub: export
    )
    result = runner.invoke(app, ["ingest", "azure", "--subscription", "s", "--analyze"])
    assert result.exit_code == 0, result.stdout
    assert "Azure escalation findings" in result.stdout


def test_cli_ingest_gcp_live(monkeypatch: pytest.MonkeyPatch) -> None:
    export = ingest_gcp_live("p", reader=FakeGcpReader())
    monkeypatch.setattr(
        "trustmesh.ingest.live_gcp.ingest_gcp_live", lambda project: export
    )
    result = runner.invoke(app, ["ingest", "gcp", "--project", "p", "--analyze"])
    assert result.exit_code == 0, result.stdout
    assert "GCP escalation findings" in result.stdout
