"""GCP binding scopes, the Azure graph's rarer edges, and per-cloud remediation."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from trustmesh.azure import parse_azure_export
from trustmesh.azure.analyze import build_azure_graph
from trustmesh.cloud.report import _gcp_binding_resource, build_cloud_report
from trustmesh.gcp import analyze_gcp
from trustmesh.gcp.iam import PROJECT, GcpRole, binding_email, parse_gcp_export, sa_scope

SA = "deployer@p.iam.gserviceaccount.com"


@pytest.mark.parametrize(
    ("raw", "email"),
    [
        (None, None),
        ("", None),
        ("projects/p", None),
        (f"serviceAccount:{SA}", SA),
        (SA, SA),
        (f"projects/p/serviceAccounts/{SA}", SA),
        (f"//iam.googleapis.com/projects/p/serviceAccounts/{SA}", SA),
    ],
)
def test_every_service_account_resource_form(raw: Any, email: str | None) -> None:
    assert binding_email(raw) == email
    expected = sa_scope(email) if email else PROJECT
    assert _gcp_binding_resource({"resource": raw}) == expected


def test_a_path_scoped_grant_is_not_project_wide() -> None:
    """Regression: the resource-path form used to be read as a project binding."""

    export = {
        "project_id": "p",
        "service_accounts": [SA, "other@p.iam.gserviceaccount.com"],
        "bindings": [
            {
                "role": "roles/iam.serviceAccountTokenCreator",
                "members": ["user:dev@example.com"],
                "resource": f"projects/p/serviceAccounts/{SA}",
            }
        ],
    }
    model = parse_gcp_export(export)
    (binding,) = model.bindings
    assert binding.resource == sa_scope(SA)
    _, graph, _ = analyze_gcp(export)
    targets = {e.dst for e in graph.out_edges("user:dev@example.com")}
    assert targets == {f"serviceAccount:{SA}"}


def test_roles_that_grant_everything_and_set_iam_on_a_service_account() -> None:
    assert GcpRole("roles/owner", frozenset(), grants_all=True).permits("anything.at.all")
    export = {
        "project_id": "p",
        "service_accounts": [SA],
        "role_definitions": [
            {
                "id": "projects/p/roles/saAdmin",
                "permissions": ["iam.serviceAccounts.setIamPolicy"],
            },
            {"id": "projects/p/roles/roleEditor", "permissions": ["iam.roles.update"]},
        ],
        "bindings": [
            {
                "role": "projects/p/roles/saAdmin",
                "members": ["user:a@example.com"],
                "resource": SA,
            },
            {"role": "projects/p/roles/roleEditor", "members": ["user:b@example.com"]},
        ],
    }
    _, graph, _ = analyze_gcp(export)
    actions = {(e.src, e.action) for e in graph.edges}
    assert ("user:a@example.com", "iam.serviceAccounts.setIamPolicy") in actions
    assert ("user:b@example.com", "iam.roles.update") in actions


AZURE: dict[str, Any] = {
    "subscription_id": "s",
    "role_definitions": [
        {"id": "owner", "name": "Owner", "actions": ["*"]},
        {
            "id": "uaa",
            "name": "User Access Administrator",
            "actions": ["Microsoft.Authorization/*"],
        },
        {
            "id": "mi",
            "name": "MI Operator",
            "actions": ["Microsoft.ManagedIdentity/userAssignedIdentities/*"],
        },
    ],
    "principals": [
        {"id": "admin-mi", "type": "ManagedIdentity"},
        {"id": "rg-owner", "type": "User"},
        {"id": "assigner", "type": "User", "member_of": ["ops", "not-exported"]},
        {"id": "ops", "type": "Group"},
    ],
    "role_assignments": [
        {
            "principal_id": "admin-mi",
            "role_definition_id": "owner",
            "scope": "/subscriptions/s",
        },
        {
            "principal_id": "rg-owner",
            "role_definition_id": "owner",
            "scope": "/subscriptions/s/resourceGroups/rg",
        },
        {
            "principal_id": "rg-owner",
            "role_definition_id": "uaa",
            "scope": "/subscriptions/s",
        },
        {"principal_id": "ops", "role_definition_id": "mi", "scope": "/subscriptions/s"},
    ],
}


def test_azure_membership_partial_owners_and_assign_without_compute() -> None:
    graph, admin = build_azure_graph(parse_azure_export(AZURE))
    assert admin == {"admin-mi"}
    membership = {
        (e.src, e.dst) for e in graph.edges if e.action == "azure:group-membership"
    }
    assert membership == {("assigner", "ops")}  # the unexported group gets no edge
    # Owner of one resource group, but able to write role assignments above it.
    assert any(e.src == "rg-owner" and e.dst == "rg-owner" for e in graph.edges)
    # Assigning identities without any compute permission is not a run-as path.
    assert not [e for e in graph.edges if e.src == "assigner" and e.dst == "admin-mi"]


def test_cloud_reports_stop_trying_edits_that_do_not_help() -> None:
    export = copy.deepcopy(AZURE)
    report = build_cloud_report("azure", export)
    remediation = report["remediation"]
    assert remediation["final_paths"] <= remediation["initial_paths"]
