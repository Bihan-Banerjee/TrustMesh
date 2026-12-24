"""Incremental graph rebuild for what-if analysis.

A remediation edit touches exactly one policy, attached to one identity, role, or
resource. Rebuilding the whole graph to see its effect re-evaluates every
principal, which is wasteful at scale. This module rebuilds only the edges the
edit can actually change and reuses the baseline graph for everything else, which
is what makes the before/after comparison fast on large environments.

Correctness rests on how graph edges depend on policy:

- Identity-driven edges (membership, attach-policy, create-credential, pass-role,
  run-as, resource access) depend only on the source principal's own and group
  policies, so an edit to a principal's policy only changes that principal's
  outward edges (and its group members').
- Assume edges depend on the target role's trust policy, so a trust edit only
  changes the inbound assume edges of that role.
- External/public access edges depend on the resource policy, so a resource-policy
  edit only changes access edges to that resource.

Every other edge is identical to the baseline and is carried over unchanged. A
conformance test asserts the incremental graph yields the same analysis as a full
rebuild across every scenario and generated environment.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto
from typing import TYPE_CHECKING, cast

from trustmesh.graph import builder as _b
from trustmesh.graph.model import IdentityGraph
from trustmesh.ir.edges import EdgeVerb, PermissionEdge
from trustmesh.ir.models import Environment, Identity, IdentityType, Resource
from trustmesh.policy.context import RequestContext

if TYPE_CHECKING:
    from trustmesh.remediate.model import PolicyEdit

_TRUST_SUFFIX = "::trust"


class _Kind(Enum):
    TRUST = auto()
    RESOURCE = auto()
    IDENTITY = auto()


@dataclass(frozen=True)
class _Affected:
    kind: _Kind
    role_id: str = ""
    resource_arn: str = ""
    identity_ids: frozenset[str] = frozenset()


def _classify(edit: PolicyEdit, env: Environment) -> _Affected:
    pid = edit.policy_id
    if pid.endswith(_TRUST_SUFFIX):
        role_id = pid[: -len(_TRUST_SUFFIX)]
        role = env.identity_by_id(role_id)
        # Only treat it as a trust edit when the id really is a role; otherwise it
        # is an inline policy that happens to be named "trust". Check the type, not
        # the current trust statements, since an edit may have emptied them.
        if role is not None and role.type is IdentityType.ROLE:
            return _Affected(_Kind.TRUST, role_id=role_id)

    for resource in env.resources:
        if resource.resource_policy_id == pid:
            return _Affected(_Kind.RESOURCE, resource_arn=resource.arn)

    affected: set[str] = set()
    for identity in env.identities:
        if pid in identity.attached_policy_ids or pid.startswith(
            f"{identity.identity_id}::"
        ):
            affected.add(identity.identity_id)
    # Group policy edits also change every member's effective permissions.
    groups = {
        identity.identity_id
        for identity in env.identities
        if identity.identity_id in affected and identity.type is IdentityType.GROUP
    }
    if groups:
        for identity in env.identities:
            if groups.intersection(identity.group_ids):
                affected.add(identity.identity_id)
    return _Affected(_Kind.IDENTITY, identity_ids=frozenset(affected))


def _is_removed(edge: PermissionEdge, affected: _Affected) -> bool:
    if affected.kind is _Kind.TRUST:
        return edge.verb is EdgeVerb.CAN_ASSUME and edge.dst == affected.role_id
    if affected.kind is _Kind.RESOURCE:
        return edge.verb is EdgeVerb.CAN_ACCESS and edge.dst == affected.resource_arn
    # Identity edit: recompute the affected principals' identity-driven edges, but
    # keep their inbound/outbound assume edges, which depend on trust, not identity.
    return edge.src in affected.identity_ids and edge.verb is not EdgeVerb.CAN_ASSUME


def rebuild_for_edit(
    baseline: IdentityGraph,
    edited_env: Environment,
    edit: PolicyEdit,
    context: RequestContext | None = None,
) -> IdentityGraph:
    """Return the graph for ``edited_env`` by recomputing only what ``edit`` changes."""

    context = context or RequestContext.empty()
    affected = _classify(edit, edited_env)
    index = _b._Index.build(edited_env)

    new = IdentityGraph()
    for node in baseline.nodes.values():
        new.add_node(node)
    for edge in baseline.edges:
        if not _is_removed(edge, affected):
            new.add_edge(edge)

    # _classify found the role or resource in edited_env, so the lookups succeed.
    if affected.kind is _Kind.TRUST:
        role = cast(Identity, edited_env.identity_by_id(affected.role_id))
        _b._assume_edges_for_role(edited_env, role, new, index, context)
    elif affected.kind is _Kind.RESOURCE:
        resource = cast(Resource, edited_env.resource_by_arn(affected.resource_arn))
        _b._resource_access_edges_for_resource(edited_env, resource, new, index, context)
        _b._resource_policy_edges_for_resource(edited_env, resource, new, index, context)
    else:
        admin = _b.admin_principal_ids(edited_env, context)
        for identity_id in affected.identity_ids:
            if identity_id in admin:
                continue
            identity = edited_env.identity_by_id(identity_id)
            if identity is None or identity.type not in (
                IdentityType.USER,
                IdentityType.ROLE,
            ):
                continue
            _b._build_principal_outward_edges(edited_env, identity, new, index, context)

    return new
