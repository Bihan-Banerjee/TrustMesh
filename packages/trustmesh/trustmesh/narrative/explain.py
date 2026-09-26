"""Deterministic, human-readable explanations of escalation paths.

Every sentence is generated from the path's own provenance: the edge verbs, the
concrete actions, and the statement ids the evaluator recorded. No language model
is involved, so the explanation is reproducible and always grounded in the
policy. The optional Phase 7 LLM layer only rephrases this text for non-technical
readers; it never invents new claims.

Example output:

    alice (user) can escalate to administrative access in 2 steps.
    Step 1: assume role ci-deployer, allowed by trust statement Sid
    AllowAliceAssume.
    Step 2: run code as role admin by passing it to a new compute resource
    (iam:PassRole in statement Sid PassAdminRole; lambda:CreateFunction in
    statement Sid CreateLambda).
    Result: full administrative access over account 111122223333.
"""

from __future__ import annotations

from trustmesh.ir.edges import EdgeVerb, PermissionEdge
from trustmesh.ir.models import Environment
from trustmesh.reach.model import EscalationKind, EscalationPath


def narrate_path(env: Environment, path: EscalationPath) -> str:
    """Produce a multi-sentence explanation of an escalation path."""

    names = _name_map(env)
    source = names.get(path.source_id, path.source_id)
    source_type = _identity_type(env, path.source_id)

    if path.kind is EscalationKind.SELF_ESCALATION:
        intro = (
            f"{source} ({source_type}) can escalate to administrative access directly."
        )
    else:
        step_word = "step" if path.length == 1 else "steps"
        intro = (
            f"{source} ({source_type}) can escalate to administrative access "
            f"in {path.length} {step_word}."
        )

    steps = [
        f"Step {index}: {_describe_edge(edge, names)}."
        for index, edge in enumerate(path.edges, start=1)
    ]

    target = names.get(path.target_id, path.target_id)
    account = _account_of(path.target_id)
    if path.kind is EscalationKind.SELF_ESCALATION:
        outcome = f"Result: {target} gains administrative access."
    else:
        suffix = f" over account {account}" if account else ""
        outcome = f"Result: full administrative access via {target}{suffix}."

    conditional_note = ""
    if path.conditional:
        conditional_note = (
            " Note: at least one step is gated by a condition that could not be "
            "proven at analysis time, so this path is reported with reduced "
            "confidence."
        )

    return " ".join([intro, *steps, outcome]) + conditional_note


def _describe_edge(edge: PermissionEdge, names: dict[str, str]) -> str:
    dst = names.get(edge.dst, edge.dst)
    provenance = _provenance(edge)

    if edge.verb is EdgeVerb.CAN_ASSUME:
        return f"assume role {dst}, allowed by {provenance}"
    if edge.verb is EdgeVerb.CAN_RUN_AS:
        return (
            f"run code as role {dst} by passing it to a new compute resource "
            f"({provenance})"
        )
    if edge.verb is EdgeVerb.CAN_ATTACH_POLICY_TO:
        return (
            f"attach an administrator policy to {dst} via {edge.action}, allowed "
            f"by {provenance}"
        )
    if edge.verb is EdgeVerb.CAN_MODIFY_POLICY_OF:
        return (
            f"rewrite the trust policy of role {dst} and assume it via "
            f"{edge.action}, allowed by {provenance}"
        )
    if edge.verb is EdgeVerb.CAN_CREATE_CREDENTIAL:
        return (
            f"mint new credentials for {dst} via {edge.action}, allowed by {provenance}"
        )
    if edge.verb is EdgeVerb.CAN_ACCESS:
        return f"access {dst} via {edge.action}, allowed by {provenance}"
    return f"{edge.verb.value} {dst} via {edge.action}"


def _provenance(edge: PermissionEdge) -> str:
    if not edge.granted_by:
        return f"action {edge.action}"
    parts = [f"statement Sid {ref.sid}" for ref in edge.granted_by]
    if len(parts) == 1:
        return parts[0]
    return "; ".join(parts)


def _name_map(env: Environment) -> dict[str, str]:
    names: dict[str, str] = {}
    for identity in env.identities:
        names[identity.identity_id] = identity.name
    for resource in env.resources:
        names[resource.arn] = resource.name
    return names


def _identity_type(env: Environment, identity_id: str) -> str:
    identity = env.identity_by_id(identity_id)
    return identity.type.value if identity is not None else "principal"


def _account_of(arn: str) -> str:
    parts = arn.split(":")
    if len(parts) >= 5:
        return parts[4]
    return ""
