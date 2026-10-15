"""Analyze a GCP IAM export for privilege-escalation paths.

Builds the shared identity graph from GCP-native evaluation and reuses the existing
reachability and risk scoring. Escalation vectors modeled:

- Set IAM policy: a member that can call ``setIamPolicy`` on the project can grant
  itself Owner (a self-escalation).
- Update a held custom role: a member with ``iam.roles.update`` that also holds a
  custom role can add permissions to it.
- Impersonate a service account: minting tokens (``getAccessToken``, ``signBlob``,
  ...) or rewriting a service account's IAM policy lets a member act as it.
- ActAs on new compute: ``iam.serviceAccounts.actAs`` plus a deploy permission runs
  code as the service account.
- Create a service-account key: minting a long-lived key for a service account.

When the reached service account is Owner-equivalent, the path reaches admin.
"""

from __future__ import annotations

from typing import Any

from trustmesh.gcp.iam import (
    ACT_AS,
    COMPUTE_DEPLOY,
    IMPERSONATE,
    KEY_CREATE,
    PROJECT,
    ROLES_UPDATE,
    SA_SET_IAM,
    SET_IAM_PROJECT,
    GcpModel,
    parse_gcp_export,
    sa_scope,
)
from trustmesh.graph.model import GraphNode, IdentityGraph, NodeKind
from trustmesh.ir.edges import EdgeConfidence, EdgeVerb, PermissionEdge, StatementRef
from trustmesh.ir.models import Environment, Identity, IdentityType
from trustmesh.reach.model import AnalysisResult
from trustmesh.reach.reachability import find_escalation_paths, find_sensitive_access
from trustmesh.risk.model import ScoredPath
from trustmesh.risk.scoring import score_paths

_TYPES: dict[str, IdentityType] = {
    "user": IdentityType.USER,
    "group": IdentityType.GROUP,
    "serviceaccount": IdentityType.SERVICE,
    "domain": IdentityType.FEDERATED,
    "public": IdentityType.FEDERATED,
    "federated": IdentityType.FEDERATED,
}


def _sa_node(email: str) -> str:
    return f"serviceAccount:{email}"


def _all_sa_nodes(model: GcpModel) -> set[str]:
    nodes = {_sa_node(email) for email in model.service_accounts}
    nodes.update(m for m, t in model.members.items() if t == "serviceaccount")
    return nodes


def _ir_env(model: GcpModel) -> Environment:
    identities: list[Identity] = []
    seen: set[str] = set()

    def add(node_id: str, member_type: str) -> None:
        if node_id in seen:
            return
        seen.add(node_id)
        is_public = member_type == "public"
        identities.append(
            Identity(
                identity_id=node_id,
                name=node_id.split(":", 1)[-1],
                type=_TYPES.get(member_type, IdentityType.FEDERATED),
                account=model.project_id,
                externally_assumable=is_public,
            )
        )

    for member, member_type in model.members.items():
        add(member, member_type)
    for node in _all_sa_nodes(model):
        add(node, "serviceaccount")

    return Environment(
        environment_id=f"gcp-{model.project_id}",
        name=f"GCP project {model.project_id}",
        identities=identities,
    )


def _admin_ids(model: GcpModel, nodes: set[str]) -> set[str]:
    return {node for node in nodes if model.is_owner(node)}


def _ref(model: GcpModel, member: str, permission: str, resource: str) -> StatementRef:
    grant = model.grant_for(member, permission, resource)
    role_id = grant.role_id if grant is not None else "gcp-role"
    policy_resource = grant.resource if grant is not None else resource
    return StatementRef(policy_id=policy_resource, sid=role_id, kind="gcp-role")


def build_gcp_graph(model: GcpModel) -> tuple[IdentityGraph, set[str]]:
    graph = IdentityGraph()
    env = _ir_env(model)
    for identity in env.identities:
        graph.add_node(
            GraphNode(
                node_id=identity.identity_id,
                kind=NodeKind.IDENTITY,
                label=identity.name,
                attrs={
                    "type": identity.type.value,
                    "account": model.project_id,
                    "externally_assumable": str(identity.externally_assumable).lower(),
                },
            )
        )

    all_nodes = set(graph.nodes)
    admin = _admin_ids(model, all_nodes)
    sa_nodes = _all_sa_nodes(model)

    for member in all_nodes:
        if member in admin:
            continue
        _self_escalation(graph, model, member)
        for sa in sa_nodes:
            if sa == member:
                continue
            _service_account_edges(graph, model, member, sa)

    return graph, admin


def _self_escalation(graph: IdentityGraph, model: GcpModel, member: str) -> None:
    if model.can_do(member, SET_IAM_PROJECT, PROJECT) and not model.is_owner(member):
        graph.add_edge(
            PermissionEdge(
                src=member,
                dst=member,
                verb=EdgeVerb.CAN_ATTACH_POLICY_TO,
                action=SET_IAM_PROJECT,
                confidence=EdgeConfidence.PROVEN,
                granted_by=[_ref(model, member, SET_IAM_PROJECT, PROJECT)],
            )
        )
        return
    if model.can_do(member, ROLES_UPDATE, PROJECT) and model.holds_custom_role(member):
        graph.add_edge(
            PermissionEdge(
                src=member,
                dst=member,
                verb=EdgeVerb.CAN_ATTACH_POLICY_TO,
                action=ROLES_UPDATE,
                confidence=EdgeConfidence.PROVEN,
                granted_by=[_ref(model, member, ROLES_UPDATE, PROJECT)],
            )
        )


def _service_account_edges(
    graph: IdentityGraph, model: GcpModel, member: str, sa: str
) -> None:
    scope = sa_scope(sa.split(":", 1)[-1])

    impersonation = next((p for p in IMPERSONATE if model.can_do(member, p, scope)), None)
    if impersonation is None and model.can_do(member, SA_SET_IAM, scope):
        impersonation = SA_SET_IAM
    if impersonation is not None:
        graph.add_edge(
            PermissionEdge(
                src=member,
                dst=sa,
                verb=EdgeVerb.CAN_ASSUME,
                action=impersonation,
                confidence=EdgeConfidence.PROVEN,
                granted_by=[_ref(model, member, impersonation, scope)],
            )
        )

    if model.can_do(member, KEY_CREATE, scope):
        graph.add_edge(
            PermissionEdge(
                src=member,
                dst=sa,
                verb=EdgeVerb.CAN_CREATE_CREDENTIAL,
                action=KEY_CREATE,
                confidence=EdgeConfidence.PROVEN,
                granted_by=[_ref(model, member, KEY_CREATE, scope)],
            )
        )

    if model.can_do(member, ACT_AS, scope):
        compute = next(
            (c for c in COMPUTE_DEPLOY if model.can_do(member, c, PROJECT)), None
        )
        if compute is not None:
            graph.add_edge(
                PermissionEdge(
                    src=member,
                    dst=sa,
                    verb=EdgeVerb.CAN_RUN_AS,
                    action=f"{ACT_AS}+{compute}",
                    confidence=EdgeConfidence.PROVEN,
                    granted_by=[_ref(model, member, ACT_AS, scope)],
                )
            )


def _analyze(
    export: dict[str, Any],
) -> tuple[Environment, IdentityGraph, AnalysisResult, set[str]]:
    model = parse_gcp_export(export)
    env = _ir_env(model)
    graph, admin = build_gcp_graph(model)
    result = AnalysisResult(
        environment_id=env.environment_id,
        escalation_paths=find_escalation_paths(graph, admin.__contains__),
        sensitive_access=find_sensitive_access(graph, admin.__contains__),
    )
    return env, graph, result, admin


def analyze_gcp(
    export: dict[str, Any],
) -> tuple[Environment, IdentityGraph, AnalysisResult]:
    """Parse and analyze a GCP export; returns the IR env, graph, and result."""

    env, graph, result, _ = _analyze(export)
    return env, graph, result


def score_gcp(export: dict[str, Any]) -> tuple[AnalysisResult, list[ScoredPath]]:
    """Analyze and score a GCP export, most-severe first."""

    env, graph, result, admin = _analyze(export)
    scored = score_paths(graph, env, result, admin.__contains__)
    return result, scored
