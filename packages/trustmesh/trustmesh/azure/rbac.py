"""Azure RBAC data model and correct permission evaluation.

Scope inheritance and NotActions subtraction are implemented here, independent of
the AWS evaluator. Action matching reuses the shared wildcard matcher so ``*`` and
segment wildcards (``Microsoft.Compute/*``, ``*/read``) behave the same way they
do for AWS actions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from trustmesh.policy.matching import action_match

# The canonical Azure privilege-escalation action: being able to write role
# assignments at a scope means you can grant yourself Owner at that scope.
ROLE_ASSIGNMENT_WRITE = "Microsoft.Authorization/roleAssignments/write"
ROLE_DEFINITION_WRITE = "Microsoft.Authorization/roleDefinitions/write"


@dataclass(frozen=True)
class AzureRole:
    """A role definition's permission sets."""

    role_id: str
    name: str
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    data_actions: tuple[str, ...] = ()
    not_data_actions: tuple[str, ...] = ()

    def permits(self, action: str, *, data: bool = False) -> bool:
        """True if this role grants ``action`` (Actions minus NotActions)."""

        allow = self.data_actions if data else self.actions
        deny = self.not_data_actions if data else self.not_actions
        if not any(action_match(p, action) for p in allow):
            return False
        return not any(action_match(p, action) for p in deny)


@dataclass(frozen=True)
class AzurePrincipal:
    principal_id: str
    name: str
    principal_type: str
    member_of: tuple[str, ...] = ()


@dataclass(frozen=True)
class AzureAssignment:
    principal_id: str
    role_id: str
    scope: str


@dataclass
class AzureModel:
    """A parsed Azure environment ready for evaluation."""

    subscription_id: str
    principals: dict[str, AzurePrincipal] = field(default_factory=dict)
    roles: dict[str, AzureRole] = field(default_factory=dict)
    assignments: list[AzureAssignment] = field(default_factory=list)
    scopes: tuple[str, ...] = ()

    @property
    def subscription_scope(self) -> str:
        return f"/subscriptions/{self.subscription_id}"

    def assignments_for(self, principal_id: str) -> list[AzureAssignment]:
        """Direct assignments plus those inherited through group membership."""

        principal = self.principals.get(principal_id)
        groups = set(principal.member_of) if principal is not None else set()
        return [
            a
            for a in self.assignments
            if a.principal_id == principal_id or a.principal_id in groups
        ]

    def grant_for(
        self, principal_id: str, action: str, scope: str, *, data: bool = False
    ) -> AzureAssignment | None:
        """Return the assignment that lets the principal do ``action`` at ``scope``.

        An assignment applies when its own scope covers the target scope (scope
        inheritance) and its role permits the action after NotActions subtraction.
        """

        for assignment in self.assignments_for(principal_id):
            if not scope_covers(assignment.scope, scope):
                continue
            role = self.roles.get(assignment.role_id)
            if role is not None and role.permits(action, data=data):
                return assignment
        return None

    def can_do(
        self, principal_id: str, action: str, scope: str, *, data: bool = False
    ) -> bool:
        return self.grant_for(principal_id, action, scope, data=data) is not None

    def is_owner(self, principal_id: str, scope: str) -> bool:
        """Owner-equivalent: full control including the power to assign roles."""

        return self.can_do(principal_id, "*", scope) and self.can_do(
            principal_id, ROLE_ASSIGNMENT_WRITE, scope
        )


def normalize_scope(scope: str) -> str:
    stripped = scope.rstrip("/")
    return stripped if stripped else "/"


def scope_covers(ancestor: str, descendant: str) -> bool:
    """True if ``ancestor`` is the same as or a parent scope of ``descendant``.

    Azure scopes are hierarchical paths, so coverage is a path-prefix test. The
    comparison is case-insensitive, matching Azure's treatment of the fixed path
    segments.
    """

    a = normalize_scope(ancestor).lower()
    d = normalize_scope(descendant).lower()
    if a == "/":
        return True
    return d == a or d.startswith(a + "/")


def parse_azure_export(export: dict[str, Any]) -> AzureModel:
    """Parse an ``az``-style export dict into an :class:`AzureModel`."""

    subscription = str(export.get("subscription_id", "unknown"))

    principals: dict[str, AzurePrincipal] = {}
    for raw in export.get("principals", []):
        pid = str(raw["id"])
        principals[pid] = AzurePrincipal(
            principal_id=pid,
            name=str(raw.get("name", pid)),
            principal_type=str(raw.get("type", "User")),
            member_of=tuple(str(g) for g in raw.get("member_of", [])),
        )

    roles: dict[str, AzureRole] = {}
    for raw in export.get("role_definitions", []):
        rid = str(raw["id"])
        roles[rid] = AzureRole(
            role_id=rid,
            name=str(raw.get("name", rid)),
            actions=tuple(str(a) for a in raw.get("actions", [])),
            not_actions=tuple(str(a) for a in raw.get("not_actions", [])),
            data_actions=tuple(str(a) for a in raw.get("data_actions", [])),
            not_data_actions=tuple(str(a) for a in raw.get("not_data_actions", [])),
        )

    assignments: list[AzureAssignment] = []
    scopes: set[str] = set()
    for raw in export.get("role_assignments", []):
        scope = normalize_scope(str(raw.get("scope", f"/subscriptions/{subscription}")))
        scopes.add(scope)
        assignments.append(
            AzureAssignment(
                principal_id=str(raw.get("principal_id", "")),
                role_id=str(raw.get("role_definition_id", "")),
                scope=scope,
            )
        )
    scopes.add(f"/subscriptions/{subscription}")

    return AzureModel(
        subscription_id=subscription,
        principals=principals,
        roles=roles,
        assignments=assignments,
        scopes=tuple(sorted(scopes)),
    )
