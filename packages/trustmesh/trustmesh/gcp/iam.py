"""GCP IAM data model, a curated role catalog, and permission evaluation.

Predefined roles are expanded over a curated catalog of the escalation-relevant
permissions (the same honest-subset approach as the AWS action catalog), or over a
generated catalog of every predefined role when ``TRUSTMESH_GCP_ROLES`` names one
(see :mod:`trustmesh.gcp.catalog`); custom roles are expanded from their
``includedPermissions``. A binding at a scope applies to that scope and everything
beneath it, so a project-level grant covers every service account in the project.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from trustmesh.policy.matching import action_match

# Project resource scope, and the service-account scope prefix.
PROJECT = "project"
SA_PREFIX = "sa:"

# Escalation-relevant permissions.
SET_IAM_PROJECT = "resourcemanager.projects.setIamPolicy"
ROLES_UPDATE = "iam.roles.update"
KEY_CREATE = "iam.serviceAccountKeys.create"
ACT_AS = "iam.serviceAccounts.actAs"
SA_SET_IAM = "iam.serviceAccounts.setIamPolicy"
IMPERSONATE = (
    "iam.serviceAccounts.getAccessToken",
    "iam.serviceAccounts.getOpenIdToken",
    "iam.serviceAccounts.implicitDelegation",
    "iam.serviceAccounts.signBlob",
    "iam.serviceAccounts.signJwt",
)
COMPUTE_DEPLOY = (
    "compute.instances.create",
    "cloudfunctions.functions.create",
    "run.services.create",
    "deploymentmanager.deployments.create",
)

# A curated subset of predefined roles mapped to their escalation-relevant
# permissions. roles/owner grants everything (handled by ``grants_all``). This is
# intentionally a documented subset, extended by custom roles from the export.
_PREDEFINED: dict[str, tuple[str, ...]] = {
    "roles/owner": (),
    "roles/editor": COMPUTE_DEPLOY,
    "roles/viewer": (),
    "roles/iam.serviceAccountTokenCreator": IMPERSONATE,
    "roles/iam.serviceAccountUser": (ACT_AS,),
    "roles/iam.serviceAccountKeyAdmin": (KEY_CREATE,),
    "roles/iam.serviceAccountAdmin": (SA_SET_IAM, "iam.serviceAccounts.create"),
    "roles/resourcemanager.projectIamAdmin": (SET_IAM_PROJECT,),
    "roles/iam.roleAdmin": (ROLES_UPDATE, "iam.roles.create"),
    "roles/iam.organizationRoleAdmin": (ROLES_UPDATE,),
    "roles/compute.admin": ("compute.instances.create", ACT_AS),
    "roles/compute.instanceAdmin.v1": ("compute.instances.create", ACT_AS),
    "roles/cloudfunctions.admin": ("cloudfunctions.functions.create", ACT_AS),
    "roles/cloudfunctions.developer": ("cloudfunctions.functions.create",),
    "roles/run.admin": ("run.services.create", ACT_AS),
    "roles/deploymentmanager.editor": ("deploymentmanager.deployments.create",),
}

_GRANTS_ALL = {"roles/owner"}
_SA_MEMBER_PREFIX = "serviceaccount:"


@dataclass(frozen=True)
class GcpRole:
    role_id: str
    permissions: frozenset[str]
    grants_all: bool = False

    def permits(self, permission: str) -> bool:
        if self.grants_all:
            return True
        return any(action_match(p, permission) for p in self.permissions)


@dataclass(frozen=True)
class GcpBinding:
    member: str
    role_id: str
    resource: str  # PROJECT or ``sa:<email>``


@dataclass
class GcpModel:
    project_id: str
    members: dict[str, str] = field(default_factory=dict)  # member -> type
    roles: dict[str, GcpRole] = field(default_factory=dict)
    bindings: list[GcpBinding] = field(default_factory=list)
    service_accounts: set[str] = field(default_factory=set)

    def bindings_for(self, member: str) -> list[GcpBinding]:
        return [b for b in self.bindings if b.member == member]

    def grant_for(self, member: str, permission: str, resource: str) -> GcpBinding | None:
        """The binding that lets ``member`` use ``permission`` on ``resource``."""

        for binding in self.bindings_for(member):
            if not resource_covers(binding.resource, resource):
                continue
            role = self.roles.get(binding.role_id)
            if role is not None and role.permits(permission):
                return binding
        return None

    def can_do(self, member: str, permission: str, resource: str) -> bool:
        return self.grant_for(member, permission, resource) is not None

    def holds_custom_role(self, member: str) -> bool:
        """Whether ``member`` holds a custom role, the only kind that can be updated."""

        return any(is_custom_role(b.role_id) for b in self.bindings_for(member))

    def is_owner(self, member: str) -> bool:
        for binding in self.bindings_for(member):
            role = self.roles.get(binding.role_id)
            if role is not None and role.grants_all:
                return True
        return False


def is_custom_role(role_id: str) -> bool:
    """Custom roles live under a project or organization; predefined ones do not.

    ``projects/<p>/roles/<r>`` and ``organizations/<o>/roles/<r>`` are custom;
    ``roles/<r>`` is predefined and cannot be changed with ``iam.roles.update``.
    """

    return role_id.startswith(("projects/", "organizations/")) and "/roles/" in role_id


def sa_scope(email: str) -> str:
    return f"{SA_PREFIX}{email}"


def resource_covers(binding_resource: str, target: str) -> bool:
    """A project-scoped binding covers every resource; otherwise it must match."""

    if binding_resource == PROJECT:
        return True
    return binding_resource == target


def _member_type(member: str) -> str:
    prefix = member.split(":", 1)[0].lower()
    if member.lower() in {"allusers", "allauthenticatedusers"}:
        return "public"
    return {
        "user": "user",
        "group": "group",
        "serviceaccount": "serviceaccount",
        "domain": "domain",
    }.get(prefix, "federated")


def _sa_email(member: str) -> str | None:
    if member.lower().startswith(_SA_MEMBER_PREFIX):
        return member.split(":", 1)[1]
    return None


def parse_gcp_export(
    export: dict[str, Any], catalog: Mapping[str, frozenset[str]] | None = None
) -> GcpModel:
    """Parse a ``gcloud ... get-iam-policy`` style export into a model.

    Accepts optional ``role_definitions`` (custom roles with ``includedPermissions``)
    and ``service_accounts`` (known SA emails), and a per-binding ``resource`` naming
    a service account (``serviceAccount:<email>`` or a bare email) for SA-scoped
    grants; bindings default to project scope. ``catalog`` (by default the one
    ``TRUSTMESH_GCP_ROLES`` names) adds every predefined role it lists.
    """

    project_id = str(export.get("project_id", "unknown"))

    roles: dict[str, GcpRole] = {}
    for role_id, permissions in _PREDEFINED.items():
        roles[role_id] = GcpRole(
            role_id=role_id,
            permissions=frozenset(permissions),
            grants_all=role_id in _GRANTS_ALL,
        )
    if catalog is None:
        from trustmesh.gcp.catalog import load_catalog

        catalog = load_catalog()
    for role_id, granted in catalog.items():
        if role_id in _GRANTS_ALL:
            continue
        known = roles[role_id].permissions if role_id in roles else frozenset()
        roles[role_id] = GcpRole(role_id=role_id, permissions=known | granted)
    for raw in export.get("role_definitions", []):
        rid = str(raw["id"])
        roles[rid] = GcpRole(
            role_id=rid,
            permissions=frozenset(str(p) for p in raw.get("permissions", [])),
            grants_all=False,
        )

    members: dict[str, str] = {}
    service_accounts: set[str] = {str(s) for s in export.get("service_accounts", [])}
    bindings: list[GcpBinding] = []

    for binding in export.get("bindings", []):
        role_id = str(binding.get("role", "roles/unknown"))
        roles.setdefault(role_id, GcpRole(role_id=role_id, permissions=frozenset()))
        resource = _binding_resource(binding.get("resource"), service_accounts)
        for member in binding.get("members", []):
            member = str(member)
            members[member] = _member_type(member)
            email = _sa_email(member)
            if email is not None:
                service_accounts.add(email)
            bindings.append(GcpBinding(member=member, role_id=role_id, resource=resource))

    return GcpModel(
        project_id=project_id,
        members=members,
        roles=roles,
        bindings=bindings,
        service_accounts=service_accounts,
    )


def binding_email(raw: Any) -> str | None:
    """The service account a binding's ``resource`` names, if it names one.

    Accepts ``serviceAccount:<email>``, a bare email, and the resource path
    ``projects/<p>/serviceAccounts/<email>`` that gcloud and the IAM API use.
    Anything else (no resource, or a project) is a project-level binding.
    """

    if not raw:
        return None
    text = str(raw).strip()
    email = _sa_email(text)
    if email is None and "/serviceaccounts/" in text.lower():
        email = text.rsplit("/", 1)[1]
    if email is None and "@" in text and "/" not in text:
        email = text
    return email or None


def _binding_resource(raw: Any, service_accounts: set[str]) -> str:
    email = binding_email(raw)
    if email is None:
        return PROJECT
    service_accounts.add(email)
    return sa_scope(email)
