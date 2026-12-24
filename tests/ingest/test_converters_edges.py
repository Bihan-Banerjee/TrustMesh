"""Small branches of the export converters and the environment generator."""

from __future__ import annotations

import random

from trustmesh.ingest import azure, generator
from trustmesh.ingest.gcp import ingest_gcp_iam


def test_azure_scopes_without_a_provider_and_dangling_assignments() -> None:
    assert azure._service_of_scope("/subscriptions/s/resourceGroups/rg") == "azure-scope"
    env = azure.ingest_azure_rbac(
        {
            "subscription_id": "s",
            "role_definitions": [{"id": "rd", "name": "Reader", "actions": ["*/read"]}],
            "principals": [{"id": "p1", "type": "User"}],
            "role_assignments": [
                {"principal_id": "ghost", "role_definition_id": "rd"},
                {"principal_id": "p1", "role_definition_id": "missing"},
            ],
        }
    )
    (identity,) = env.identities
    assert identity.inline_policies == [] or not identity.inline_policies[0].statements


def test_gcp_members_in_several_bindings_are_one_identity() -> None:
    env = ingest_gcp_iam(
        {
            "project_id": "p",
            "bindings": [
                {"role": "roles/viewer", "members": ["user:a@example.com"]},
                {"role": "roles/editor", "members": ["user:a@example.com"]},
            ],
        }
    )
    (identity,) = env.identities
    statements = [s for p in identity.inline_policies for s in p.statements]
    assert sorted(a for s in statements for a in s.actions) == [
        "roles/editor",
        "roles/viewer",
    ]


def test_benign_trusts_need_users() -> None:
    generator._wire_benign_trusts([], random.Random(1))
