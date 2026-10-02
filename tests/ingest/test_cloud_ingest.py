"""Tests for the experimental Azure and GCP ingestors mapping into the shared IR."""

from __future__ import annotations

from trustmesh.graph import build_graph
from trustmesh.ingest.azure import ingest_azure_rbac
from trustmesh.ingest.gcp import ingest_gcp_iam
from trustmesh.ir.models import IdentityType


def test_azure_rbac_maps_into_ir() -> None:
    export = {
        "subscription_id": "sub-123",
        "principals": [
            {"id": "p1", "name": "Alice", "type": "User"},
            {"id": "p2", "name": "ci-sp", "type": "ServicePrincipal"},
        ],
        "role_definitions": [
            {
                "id": "rd1",
                "name": "Contributor",
                "actions": ["*"],
                "not_actions": ["Microsoft.Authorization/*/Delete"],
                "assignable_scopes": ["/subscriptions/sub-123"],
            }
        ],
        "role_assignments": [
            {
                "principal_id": "p1",
                "role_definition_id": "rd1",
                "scope": "/subscriptions/sub-123/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/data",
            }
        ],
    }

    env = ingest_azure_rbac(export)
    assert env.environment_id == "azure-sub-123"
    alice = env.identity_by_id("p1")
    assert alice is not None
    assert alice.type is IdentityType.USER
    assert alice.inline_policies[0].statements[0].actions == ["*"]
    assert alice.inline_policies[0].statements[0].not_actions == [
        "Microsoft.Authorization/*/Delete"
    ]
    sp = env.identity_by_id("p2")
    assert sp is not None and sp.type is IdentityType.SERVICE
    # the scope became a resource with a parsed service
    assert any(r.service == "Microsoft.Storage" for r in env.resources)
    # the environment flows through the graph builder without error
    assert build_graph(env).node_count == len(env.identities) + len(env.resources)


def test_gcp_iam_maps_into_ir() -> None:
    policy = {
        "project_id": "my-proj",
        "bindings": [
            {
                "role": "roles/owner",
                "members": [
                    "user:alice@example.com",
                    "serviceAccount:ci@my-proj.iam.gserviceaccount.com",
                ],
            },
            {"role": "roles/viewer", "members": ["allUsers", "group:eng@example.com"]},
        ],
    }

    env = ingest_gcp_iam(policy)
    assert env.environment_id == "gcp-my-proj"
    assert {i.type for i in env.identities} >= {
        IdentityType.USER,
        IdentityType.SERVICE,
        IdentityType.GROUP,
        IdentityType.FEDERATED,
    }
    public = env.identity_by_id("allUsers")
    assert public is not None and public.externally_assumable
    alice = env.identity_by_id("user:alice@example.com")
    assert alice is not None
    assert alice.inline_policies[0].statements[0].actions == ["roles/owner"]
    assert len(env.resources) == 1 and env.resources[0].service == "cloudresourcemanager"
    assert build_graph(env).node_count == len(env.identities) + len(env.resources)
