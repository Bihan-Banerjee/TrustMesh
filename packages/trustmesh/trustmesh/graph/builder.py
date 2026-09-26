"""Build the identity-resource graph from an evaluated environment.

The builder probes capabilities: for each principal and each candidate target, it
asks the policy evaluator whether an edge-creating action is allowed, and records
an edge with the exact statement provenance the evaluator returned. Edge
confidence follows the evaluator: a conditional (unproven) allow becomes a
conditional edge rather than being dropped or asserted.

Two edge classes:

- Direct edges come from a single allowed action (assume, attach-policy,
  create-credential, access a resource, pass a role).
- Derived edges require combining two of the source's own permissions. The one
  the builder computes is ``can-run-as``: holding ``iam:PassRole`` on a role plus
  a compute-creation action (for example ``lambda:CreateFunction``) lets the
  principal run code as that role. Encoding it as an edge makes the Phase 2
  reachability engine's job direct.
"""

from __future__ import annotations

from dataclasses import dataclass

from trustmesh.graph.model import GraphNode, IdentityGraph, NodeKind
from trustmesh.ir.edges import (
    EdgeConfidence,
    EdgeVerb,
    PermissionEdge,
    StatementRef,
)
from trustmesh.ir.models import Effect, Environment, Identity, IdentityType
from trustmesh.policy.context import RequestContext
from trustmesh.policy.evaluator import Decision, evaluate


@dataclass(frozen=True)
class IdentityTargetProbe:
    """An action that acts on another identity, and the verb it implies."""

    action: str
    verb: EdgeVerb
    target_types: tuple[IdentityType, ...]


@dataclass(frozen=True)
class ResourceProbe:
    """An action that accesses a resource, and the services it applies to."""

    action: str
    services: tuple[str, ...]


IDENTITY_TARGET_PROBES: tuple[IdentityTargetProbe, ...] = (
    IdentityTargetProbe(
        "iam:AttachUserPolicy", EdgeVerb.CAN_ATTACH_POLICY_TO, (IdentityType.USER,)
    ),
    IdentityTargetProbe(
        "iam:PutUserPolicy", EdgeVerb.CAN_ATTACH_POLICY_TO, (IdentityType.USER,)
    ),
    IdentityTargetProbe(
        "iam:AttachRolePolicy", EdgeVerb.CAN_ATTACH_POLICY_TO, (IdentityType.ROLE,)
    ),
    IdentityTargetProbe(
        "iam:PutRolePolicy", EdgeVerb.CAN_ATTACH_POLICY_TO, (IdentityType.ROLE,)
    ),
    IdentityTargetProbe(
        "iam:AttachGroupPolicy", EdgeVerb.CAN_ATTACH_POLICY_TO, (IdentityType.GROUP,)
    ),
    IdentityTargetProbe(
        "iam:PutGroupPolicy", EdgeVerb.CAN_ATTACH_POLICY_TO, (IdentityType.GROUP,)
    ),
    IdentityTargetProbe(
        "iam:UpdateAssumeRolePolicy", EdgeVerb.CAN_MODIFY_POLICY_OF, (IdentityType.ROLE,)
    ),
    IdentityTargetProbe(
        "iam:CreateAccessKey", EdgeVerb.CAN_CREATE_CREDENTIAL, (IdentityType.USER,)
    ),
    IdentityTargetProbe(
        "iam:CreateLoginProfile", EdgeVerb.CAN_CREATE_CREDENTIAL, (IdentityType.USER,)
    ),
    IdentityTargetProbe(
        "iam:UpdateLoginProfile", EdgeVerb.CAN_CREATE_CREDENTIAL, (IdentityType.USER,)
    ),
)

RESOURCE_PROBES: tuple[ResourceProbe, ...] = (
    ResourceProbe("s3:GetObject", ("s3",)),
    ResourceProbe("s3:PutObject", ("s3",)),
    ResourceProbe("kms:Decrypt", ("kms",)),
    ResourceProbe("secretsmanager:GetSecretValue", ("secretsmanager",)),
)

# Compute-creation actions that, paired with iam:PassRole, let a principal run
# code as the passed role.
COMPUTE_CREATE_ACTIONS: tuple[str, ...] = (
    "lambda:CreateFunction",
    "ec2:RunInstances",
    "glue:CreateDevEndpoint",
    "cloudformation:CreateStack",
    "datapipeline:CreatePipeline",
    "ssm:SendCommand",
)


def build_graph(env: Environment, context: RequestContext | None = None) -> IdentityGraph:
    """Construct the identity-resource graph for ``env``."""

    context = context or RequestContext.empty()
    graph = IdentityGraph()
    _add_nodes(env, graph)

    principals = [
        i for i in env.identities if i.type in (IdentityType.USER, IdentityType.ROLE)
    ]

    for principal in principals:
        _build_membership_edges(env, principal, graph)
        _build_assume_edges(env, principal, graph, context)
        _build_identity_target_edges(env, principal, graph, context)
        _build_credential_edges_marker(env, principal, graph, context)
        _build_resource_edges(env, principal, graph, context)
        _build_passrole_and_runas_edges(env, principal, graph, context)

    return graph


def _add_nodes(env: Environment, graph: IdentityGraph) -> None:
    for identity in env.identities:
        graph.add_node(
            GraphNode(
                node_id=identity.identity_id,
                kind=NodeKind.IDENTITY,
                label=identity.name,
                attrs={
                    "type": identity.type.value,
                    "account": identity.account,
                    "externally_assumable": str(identity.externally_assumable).lower(),
                },
            )
        )
    for resource in env.resources:
        graph.add_node(
            GraphNode(
                node_id=resource.arn,
                kind=NodeKind.RESOURCE,
                label=resource.name,
                attrs={
                    "service": resource.service,
                    "sensitivity": resource.sensitivity.value,
                    "account": resource.account,
                },
            )
        )


def _build_membership_edges(
    env: Environment, principal: Identity, graph: IdentityGraph
) -> None:
    for group_id in principal.group_ids:
        if group_id in graph.nodes:
            graph.add_edge(
                PermissionEdge(
                    src=principal.identity_id,
                    dst=group_id,
                    verb=EdgeVerb.MEMBER_OF,
                    action="iam:group-membership",
                    confidence=EdgeConfidence.PROVEN,
                )
            )


def _build_assume_edges(
    env: Environment, principal: Identity, graph: IdentityGraph, context: RequestContext
) -> None:
    for role in env.identities:
        if role.type is not IdentityType.ROLE or not role.trust_policy:
            continue
        if role.identity_id == principal.identity_id:
            continue
        decision = _assume_decision(role, principal, context)
        if decision is None:
            continue
        graph.add_edge(
            PermissionEdge(
                src=principal.identity_id,
                dst=role.identity_id,
                verb=EdgeVerb.CAN_ASSUME,
                action="sts:AssumeRole",
                confidence=_confidence(decision),
                granted_by=list(decision.allow_refs),
                gating_conditions=list(decision.unproven_conditions),
            )
        )


def _assume_decision(
    role: Identity, principal: Identity, context: RequestContext
) -> Decision | None:
    """Evaluate a role's trust policy for a would-be assumer.

    The trust policy is resource-based on the role, so principal matching and
    conditions apply, but there is no separate resource ARN to match.
    """

    from trustmesh.policy.conditions import evaluate_conditions
    from trustmesh.policy.evaluator import DecisionEffect
    from trustmesh.policy.matching import action_match

    account_root = f"arn:aws:iam::{principal.account}:root"
    allow_ref: StatementRef | None = None
    conditional = False
    unproven: tuple[str, ...] = ()

    for stmt in role.trust_policy:
        if stmt.effect is not Effect.ALLOW:
            continue
        if not any(action_match(p, "sts:AssumeRole") for p in stmt.actions):
            continue
        principals = set(stmt.principals)
        if not (
            "*" in principals
            or principal.identity_id in principals
            or account_root in principals
        ):
            continue
        result = evaluate_conditions(stmt.conditions, context)
        if result.blocked:
            continue
        allow_ref = StatementRef(
            policy_id=f"{role.identity_id}::trust", sid=stmt.sid, kind="trust"
        )
        conditional = result.conditional
        unproven = result.unproven
        if not conditional:
            break

    if allow_ref is None:
        return None
    return Decision(
        effect=DecisionEffect.ALLOWED,
        allow_refs=(allow_ref,),
        conditional=conditional,
        unproven_conditions=unproven,
    )


def _build_identity_target_edges(
    env: Environment, principal: Identity, graph: IdentityGraph, context: RequestContext
) -> None:
    targets = list(env.identities)
    for probe in IDENTITY_TARGET_PROBES:
        if probe.verb is EdgeVerb.CAN_CREATE_CREDENTIAL:
            continue  # handled by the credential marker pass
        for target in targets:
            if target.type not in probe.target_types:
                continue
            decision = evaluate(env, principal, probe.action, target.identity_id, context)
            if not decision.allowed:
                continue
            graph.add_edge(
                PermissionEdge(
                    src=principal.identity_id,
                    dst=target.identity_id,
                    verb=probe.verb,
                    action=probe.action,
                    confidence=_confidence(decision),
                    granted_by=list(decision.allow_refs),
                    gating_conditions=list(decision.unproven_conditions),
                )
            )


def _build_credential_edges_marker(
    env: Environment, principal: Identity, graph: IdentityGraph, context: RequestContext
) -> None:
    for probe in IDENTITY_TARGET_PROBES:
        if probe.verb is not EdgeVerb.CAN_CREATE_CREDENTIAL:
            continue
        for target in env.identities:
            if target.type not in probe.target_types:
                continue
            decision = evaluate(env, principal, probe.action, target.identity_id, context)
            if not decision.allowed:
                continue
            graph.add_edge(
                PermissionEdge(
                    src=principal.identity_id,
                    dst=target.identity_id,
                    verb=probe.verb,
                    action=probe.action,
                    confidence=_confidence(decision),
                    granted_by=list(decision.allow_refs),
                    gating_conditions=list(decision.unproven_conditions),
                )
            )


def _build_resource_edges(
    env: Environment, principal: Identity, graph: IdentityGraph, context: RequestContext
) -> None:
    for resource in env.resources:
        for probe in RESOURCE_PROBES:
            if resource.service not in probe.services:
                continue
            for target_arn in _resource_probe_arns(resource.arn, resource.service):
                decision = evaluate(env, principal, probe.action, target_arn, context)
                if not decision.allowed:
                    continue
                graph.add_edge(
                    PermissionEdge(
                        src=principal.identity_id,
                        dst=resource.arn,
                        verb=EdgeVerb.CAN_ACCESS,
                        action=probe.action,
                        confidence=_confidence(decision),
                        granted_by=list(decision.allow_refs),
                        gating_conditions=list(decision.unproven_conditions),
                    )
                )
                break  # one access edge per (principal, resource, probe) is enough


def _resource_probe_arns(arn: str, service: str) -> tuple[str, ...]:
    if service == "s3":
        return (arn, f"{arn}/*")
    return (arn,)


def _build_passrole_and_runas_edges(
    env: Environment, principal: Identity, graph: IdentityGraph, context: RequestContext
) -> None:
    can_create_compute = _first_allowed_compute_action(env, principal, context)

    for role in env.identities:
        if role.type is not IdentityType.ROLE:
            continue
        decision = evaluate(env, principal, "iam:PassRole", role.identity_id, context)
        if not decision.allowed:
            continue
        graph.add_edge(
            PermissionEdge(
                src=principal.identity_id,
                dst=role.identity_id,
                verb=EdgeVerb.CAN_PASS_ROLE,
                action="iam:PassRole",
                confidence=_confidence(decision),
                granted_by=list(decision.allow_refs),
                gating_conditions=list(decision.unproven_conditions),
            )
        )
        if can_create_compute is not None:
            compute_action, compute_decision = can_create_compute
            refs = list(decision.allow_refs) + list(compute_decision.allow_refs)
            conditional = decision.conditional or compute_decision.conditional
            graph.add_edge(
                PermissionEdge(
                    src=principal.identity_id,
                    dst=role.identity_id,
                    verb=EdgeVerb.CAN_RUN_AS,
                    action=f"iam:PassRole+{compute_action}",
                    confidence=EdgeConfidence.CONDITIONAL
                    if conditional
                    else EdgeConfidence.PROVEN,
                    granted_by=refs,
                    gating_conditions=list(decision.unproven_conditions)
                    + list(compute_decision.unproven_conditions),
                )
            )


def _first_allowed_compute_action(
    env: Environment, principal: Identity, context: RequestContext
) -> tuple[str, Decision] | None:
    for action in COMPUTE_CREATE_ACTIONS:
        decision = evaluate(env, principal, action, "*", context)
        if decision.allowed:
            return action, decision
    return None


def _confidence(decision: Decision) -> EdgeConfidence:
    return EdgeConfidence.CONDITIONAL if decision.conditional else EdgeConfidence.PROVEN
