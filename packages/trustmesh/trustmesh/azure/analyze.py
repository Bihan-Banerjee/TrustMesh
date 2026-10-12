"""Analyze an Azure RBAC export for privilege-escalation paths.

Builds the shared :class:`~trustmesh.graph.model.IdentityGraph` from Azure-native
evaluation (correct NotActions subtraction and scope inheritance), then reuses the
existing reachability and risk scoring so Azure findings are produced, ranked, and
narrated exactly like AWS ones.

Escalation vectors modeled:

- Role-assignment write: a principal that can write role assignments at a scope
  (for example a custom role or User Access Administrator) can grant itself Owner
  there. Modeled as a self attach-policy edge, which the reachability engine flags
  as a self-escalation.
- Managed-identity run-as: a principal that can both assign a user-assigned managed
  identity and create or modify compute can run code as that identity. When the
  identity is Owner-equivalent this is a run-as escalation.
"""

from __future__ import annotations

from typing import Any

from trustmesh.azure.rbac import (
    ROLE_ASSIGNMENT_WRITE,
    AzureModel,
    parse_azure_export,
)
from trustmesh.graph.model import GraphNode, IdentityGraph, NodeKind
from trustmesh.ir.edges import EdgeConfidence, EdgeVerb, PermissionEdge, StatementRef
from trustmesh.ir.models import Environment, Identity, IdentityType
from trustmesh.reach.model import AnalysisResult
from trustmesh.reach.reachability import find_escalation_paths, find_sensitive_access
from trustmesh.risk.model import ScoredPath
from trustmesh.risk.scoring import score_paths

_MI_ASSIGN = "Microsoft.ManagedIdentity/userAssignedIdentities/assign/action"
_COMPUTE_RUN_ACTIONS = (
    "Microsoft.Compute/virtualMachines/write",
    "Microsoft.Compute/virtualMachines/runCommand/action",
    "Microsoft.Compute/virtualMachineScaleSets/write",
)
_MANAGED_IDENTITY_TYPES = {"managedidentity", "serviceprincipal", "application"}

_PRINCIPAL_TYPES: dict[str, IdentityType] = {
    "user": IdentityType.USER,
    "group": IdentityType.GROUP,
    "serviceprincipal": IdentityType.SERVICE,
    "application": IdentityType.SERVICE,
    "managedidentity": IdentityType.SERVICE,
    "foreigngroup": IdentityType.FEDERATED,
}


def _ir_type(principal_type: str) -> IdentityType:
    return _PRINCIPAL_TYPES.get(
        principal_type.replace(" ", "").lower(), IdentityType.USER
    )


def _ir_env(model: AzureModel) -> Environment:
    """A minimal IR environment that gives the narrator names and types."""

    identities = [
        Identity(
            identity_id=p.principal_id,
            name=p.name,
            type=_ir_type(p.principal_type),
            account=model.subscription_id,
        )
        for p in model.principals.values()
    ]
    return Environment(
        environment_id=f"azure-{model.subscription_id}",
        name=f"Azure subscription {model.subscription_id}",
        identities=identities,
    )


def _admin_ids(model: AzureModel) -> set[str]:
    scope = model.subscription_scope
    return {pid for pid in model.principals if model.is_owner(pid, scope)}


def _ref(role_name: str, scope: str) -> StatementRef:
    return StatementRef(policy_id=scope, sid=role_name, kind="azure-role")


def build_azure_graph(model: AzureModel) -> tuple[IdentityGraph, set[str]]:
    """Build the identity graph and the set of Owner-equivalent (admin) nodes."""

    graph = IdentityGraph()
    for p in model.principals.values():
        graph.add_node(
            GraphNode(
                node_id=p.principal_id,
                kind=NodeKind.IDENTITY,
                label=p.name,
                attrs={
                    "type": p.principal_type.lower(),
                    "account": model.subscription_id,
                },
            )
        )

    admin = _admin_ids(model)
    admin_mis = [
        pid
        for pid in admin
        if model.principals[pid].principal_type.replace(" ", "").lower()
        in _MANAGED_IDENTITY_TYPES
    ]

    for pid, principal in model.principals.items():
        if pid in admin:
            continue
        _add_membership_edges(graph, principal)
        _add_self_escalation_edge(graph, model, pid)
        _add_managed_identity_runas(graph, model, pid, admin_mis)

    return graph, admin


def _add_membership_edges(graph: IdentityGraph, principal: Any) -> None:
    for group_id in principal.member_of:
        if group_id in graph.nodes:
            graph.add_edge(
                PermissionEdge(
                    src=principal.principal_id,
                    dst=group_id,
                    verb=EdgeVerb.MEMBER_OF,
                    action="azure:group-membership",
                )
            )


def _add_self_escalation_edge(graph: IdentityGraph, model: AzureModel, pid: str) -> None:
    for scope in model.scopes:
        if model.is_owner(pid, scope):
            continue  # already Owner here; not an escalation
        grant = model.grant_for(pid, ROLE_ASSIGNMENT_WRITE, scope)
        if grant is None:
            continue
        role = model.roles.get(grant.role_id)
        role_name = role.name if role is not None else grant.role_id
        graph.add_edge(
            PermissionEdge(
                src=pid,
                dst=pid,
                verb=EdgeVerb.CAN_ATTACH_POLICY_TO,
                action=ROLE_ASSIGNMENT_WRITE,
                confidence=EdgeConfidence.PROVEN,
                granted_by=[_ref(role_name, grant.scope)],
            )
        )
        return


def _add_managed_identity_runas(
    graph: IdentityGraph, model: AzureModel, pid: str, admin_mis: list[str]
) -> None:
    if not admin_mis:
        return
    # The principal needs to assign a managed identity and create/modify compute.
    # Both are checked across every scope the principal holds, since the two grants
    # may come from assignments at different scopes (for example a resource group).
    assign_grant = next(
        (g for scope in model.scopes if (g := model.grant_for(pid, _MI_ASSIGN, scope))),
        None,
    )
    if assign_grant is None:
        return
    compute_grant = next(
        (
            g
            for scope in model.scopes
            for action in _COMPUTE_RUN_ACTIONS
            if (g := model.grant_for(pid, action, scope))
        ),
        None,
    )
    if compute_grant is None:
        return
    assign_role = model.roles.get(assign_grant.role_id)
    assign_name = assign_role.name if assign_role is not None else assign_grant.role_id
    for mi in admin_mis:
        if mi == pid:
            continue
        graph.add_edge(
            PermissionEdge(
                src=pid,
                dst=mi,
                verb=EdgeVerb.CAN_RUN_AS,
                action=f"{_MI_ASSIGN}+compute",
                confidence=EdgeConfidence.PROVEN,
                granted_by=[_ref(assign_name, assign_grant.scope)],
            )
        )


def analyze_azure(
    export: dict[str, Any],
) -> tuple[Environment, IdentityGraph, AnalysisResult]:
    """Parse and analyze an Azure export; returns the IR env, graph, and result."""

    model = parse_azure_export(export)
    env = _ir_env(model)
    graph, admin = build_azure_graph(model)

    def is_admin(node_id: str) -> bool:
        return node_id in admin

    result = AnalysisResult(
        environment_id=env.environment_id,
        escalation_paths=find_escalation_paths(graph, is_admin),
        sensitive_access=find_sensitive_access(graph, is_admin),
    )
    return env, graph, result


def score_azure(export: dict[str, Any]) -> tuple[AnalysisResult, list[ScoredPath]]:
    """Analyze and score an Azure export, returning results ranked most-severe first."""

    model = parse_azure_export(export)
    env = _ir_env(model)
    graph, admin = build_azure_graph(model)

    def is_admin(node_id: str) -> bool:
        return node_id in admin

    result = AnalysisResult(
        environment_id=env.environment_id,
        escalation_paths=find_escalation_paths(graph, is_admin),
        sensitive_access=find_sensitive_access(graph, is_admin),
    )
    scored = score_paths(graph, env, result, is_admin)
    return result, scored
