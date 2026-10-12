"""Experimental Azure RBAC ingestor: map an Azure role-assignment export into the
shared TrustMesh IR.

The IR was designed to be vendor-neutral, and this is the first step toward it:
Azure principals become identities, role definitions plus their assignments become
inline policies (the role's actions scoped to the assignment scope), and distinct
scopes become resources. The whole environment then flows through the same graph
builder, reachability, and visualization as AWS.

Scope: this maps Azure RBAC into the shared IR for visualization and the
structural graph. For correct Azure *evaluation* (NotActions subtraction, scope
inheritance) and Azure-specific escalation detection (role-assignment write and
managed-identity run-as), use :mod:`trustmesh.azure`, which analyzes the same
export with Azure-native semantics and the shared reachability and scoring. The
input is a plain dict (typically parsed from ``az role assignment list`` plus
``az role definition list``) so no Azure SDK is required.

Expected input shape::

    {
      "subscription_id": "00000000-0000-0000-0000-000000000000",
      "principals": [
        {"id": "p1", "name": "Alice", "type": "User"}
      ],
      "role_definitions": [
        {"id": "rd1", "name": "Contributor",
         "actions": ["*"], "not_actions": ["Microsoft.Authorization/*/Delete"],
         "assignable_scopes": ["/subscriptions/.../"]}
      ],
      "role_assignments": [
        {"principal_id": "p1", "role_definition_id": "rd1",
         "scope": "/subscriptions/.../resourceGroups/rg1"}
      ]
    }
"""

from __future__ import annotations

from typing import Any

from trustmesh.ir.models import (
    Account,
    Effect,
    Environment,
    Identity,
    IdentityType,
    InlinePolicy,
    Resource,
    Statement,
)

_PRINCIPAL_TYPES: dict[str, IdentityType] = {
    "user": IdentityType.USER,
    "group": IdentityType.GROUP,
    "serviceprincipal": IdentityType.SERVICE,
    "application": IdentityType.SERVICE,
    "managedidentity": IdentityType.SERVICE,
    "foreigngroup": IdentityType.FEDERATED,
}


def _principal_type(raw: str) -> IdentityType:
    return _PRINCIPAL_TYPES.get(raw.replace(" ", "").lower(), IdentityType.FEDERATED)


def _service_of_scope(scope: str) -> str:
    """Pull a coarse service name out of an Azure resource scope path."""

    for part in scope.split("/"):
        if "." in part and part.lower().startswith("microsoft."):
            return part
    return "azure-scope"


def ingest_azure_rbac(export: dict[str, Any]) -> Environment:
    """Convert an Azure RBAC export dict into an :class:`Environment`."""

    subscription = str(export.get("subscription_id", "unknown"))
    env_id = f"azure-{subscription}"

    role_defs = {str(rd["id"]): rd for rd in export.get("role_definitions", [])}

    identities: dict[str, Identity] = {}
    for raw in export.get("principals", []):
        pid = str(raw["id"])
        identities[pid] = Identity(
            identity_id=pid,
            name=str(raw.get("name", pid)),
            type=_principal_type(str(raw.get("type", "user"))),
            account=subscription,
        )

    # Collect the statements each principal gains from its role assignments.
    statements_by_principal: dict[str, list[Statement]] = {}
    scopes: set[str] = set()
    for index, assignment in enumerate(export.get("role_assignments", [])):
        pid = str(assignment.get("principal_id", ""))
        rd = role_defs.get(str(assignment.get("role_definition_id", "")))
        if pid not in identities or rd is None:
            continue
        scope = str(assignment.get("scope", f"/subscriptions/{subscription}"))
        scopes.add(scope)
        statements_by_principal.setdefault(pid, []).append(
            Statement(
                sid=f"{rd.get('name', 'role')}-{index}",
                effect=Effect.ALLOW,
                actions=[str(a) for a in rd.get("actions", [])],
                not_actions=[str(a) for a in rd.get("not_actions", [])],
                # Azure scope inheritance: an assignment at a scope applies to it
                # and everything beneath it, so match the scope and its descendants.
                resources=[scope, f"{scope.rstrip('/')}/*"],
            )
        )

    for pid, statements in statements_by_principal.items():
        identity = identities[pid]
        identities[pid] = identity.model_copy(
            update={
                "inline_policies": [
                    InlinePolicy(name="azure-rbac", statements=statements)
                ]
            }
        )

    resources = [
        Resource(
            arn=scope,
            name=scope.rstrip("/").split("/")[-1] or scope,
            service=_service_of_scope(scope),
            resource_type="azure-scope",
            account=subscription,
        )
        for scope in sorted(scopes)
    ]

    return Environment(
        environment_id=env_id,
        name=f"Azure subscription {subscription}",
        accounts=[Account(account_id=subscription, name="azure")],
        identities=list(identities.values()),
        resources=resources,
    )
