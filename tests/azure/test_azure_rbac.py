"""Real Azure RBAC semantics: NotActions subtraction, scope inheritance, and the
role-assignment / managed-identity escalation vectors."""

from __future__ import annotations

from trustmesh.azure import parse_azure_export, score_azure
from trustmesh.azure.rbac import ROLE_ASSIGNMENT_WRITE, scope_covers

SUB = "sub-1"
SUB_SCOPE = f"/subscriptions/{SUB}"
RG_SCOPE = f"{SUB_SCOPE}/resourceGroups/rg1"

EXPORT = {
    "subscription_id": SUB,
    "role_definitions": [
        {"id": "owner", "name": "Owner", "actions": ["*"], "not_actions": []},
        {
            "id": "contributor",
            "name": "Contributor",
            "actions": ["*"],
            "not_actions": [
                "Microsoft.Authorization/*/write",
                "Microsoft.Authorization/*/delete",
            ],
        },
        {
            "id": "uaa",
            "name": "User Access Administrator",
            "actions": ["*/read", "Microsoft.Authorization/*", "Microsoft.Support/*"],
            "not_actions": [],
        },
        {
            "id": "vmc",
            "name": "VM Contributor",
            "actions": [
                "Microsoft.Compute/*",
                "Microsoft.ManagedIdentity/userAssignedIdentities/*",
            ],
            "not_actions": [],
        },
    ],
    "principals": [
        {"id": "owner-user", "name": "owner-user", "type": "User"},
        {"id": "contributor-user", "name": "contributor-user", "type": "User"},
        {"id": "uaa-user", "name": "uaa-user", "type": "User"},
        {"id": "vm-user", "name": "vm-user", "type": "User"},
        {"id": "admin-mi", "name": "admin-mi", "type": "ManagedIdentity"},
    ],
    "role_assignments": [
        {"principal_id": "owner-user", "role_definition_id": "owner", "scope": SUB_SCOPE},
        {
            "principal_id": "contributor-user",
            "role_definition_id": "contributor",
            "scope": SUB_SCOPE,
        },
        {"principal_id": "uaa-user", "role_definition_id": "uaa", "scope": SUB_SCOPE},
        {"principal_id": "vm-user", "role_definition_id": "vmc", "scope": SUB_SCOPE},
        {"principal_id": "admin-mi", "role_definition_id": "owner", "scope": SUB_SCOPE},
    ],
}


def test_scope_covers_is_a_prefix_test() -> None:
    assert scope_covers(SUB_SCOPE, RG_SCOPE)
    assert scope_covers("/", RG_SCOPE)
    assert not scope_covers(RG_SCOPE, SUB_SCOPE)


def test_scope_inheritance_grants_descendants() -> None:
    model = parse_azure_export(EXPORT)
    # Owner assigned at the subscription can act on a resource group beneath it.
    assert model.can_do("owner-user", "Microsoft.Compute/virtualMachines/write", RG_SCOPE)


def test_not_actions_subtract() -> None:
    model = parse_azure_export(EXPORT)
    # Contributor has Actions "*" but NotActions remove authorization writes, so it
    # cannot assign roles; Owner can. This is the distinction the AWS evaluator
    # could not express.
    assert not model.can_do("contributor-user", ROLE_ASSIGNMENT_WRITE, SUB_SCOPE)
    assert model.can_do("owner-user", ROLE_ASSIGNMENT_WRITE, SUB_SCOPE)


def test_owner_detection() -> None:
    model = parse_azure_export(EXPORT)
    assert model.is_owner("owner-user", SUB_SCOPE)
    assert not model.is_owner("contributor-user", SUB_SCOPE)
    assert not model.is_owner("uaa-user", SUB_SCOPE)


def test_findings() -> None:
    _, scored = score_azure(EXPORT)
    sources = {s.path.source_id for s in scored}
    # UAA escalates by granting itself Owner (role-assignment write).
    assert "uaa-user" in sources
    # Contributor and VM Contributor escalate via a privileged managed identity.
    assert "contributor-user" in sources
    assert "vm-user" in sources
    # Owner is already admin and is not reported as a source.
    assert "owner-user" not in sources
    assert all(s.severity.value in {"critical", "high", "medium", "low"} for s in scored)
