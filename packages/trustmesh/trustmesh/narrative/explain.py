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

from trustmesh.ir.edges import EdgeVerb, PermissionEdge, StatementRef
from trustmesh.ir.models import Environment, Identity
from trustmesh.policy.evaluator import Decision, DecisionEffect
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


def narrate_decision(
    env: Environment,
    principal: Identity,
    action: str,
    resource_arn: str,
    decision: Decision,
) -> str:
    """Explain, in one or two sentences, why a request is allowed or denied.

    This is the "why" counterpart to escalation narration: it names the exact
    statement that grants access, or the reason and layer that blocks it, so a
    reviewer can see precisely which control is responsible.
    """

    name = env.identity_by_id(principal.identity_id)
    who = name.name if name is not None else principal.identity_id

    if decision.allowed:
        refs = _refs(decision.allow_refs)
        sentence = (
            f"{who} is ALLOWED to perform {action} on {resource_arn}, granted by {refs}."
        )
        if decision.conditional:
            gated = ", ".join(decision.unproven_conditions) or "an unproven condition"
            sentence += (
                f" This allow is conditional on {gated}, so it is reported with "
                "reduced confidence."
            )
        return sentence

    if decision.effect is DecisionEffect.EXPLICIT_DENY:
        refs = _refs(decision.deny_refs)
        return (
            f"{who} is explicitly DENIED {action} on {resource_arn} by {refs}. "
            "An explicit deny overrides every allow."
        )

    # Implicit deny: the evaluator's reason names the responsible layer.
    reason = decision.reason or "no matching Allow"
    return f"{who} is DENIED {action} on {resource_arn}: {reason}."


def _refs(refs: tuple[StatementRef, ...]) -> str:
    parts = [f"{r.policy_id}#{r.sid}" for r in refs]
    return "; ".join(parts) if parts else "an implicit grant"


_K8S_PHRASES: dict[str, str] = {
    "k8s:create pods/exec": "exec into a running pod of service account {dst}",
    "k8s:get nodes/proxy": (
        "reach the kubelet API through nodes/proxy and exec as service account {dst}"
    ),
    "k8s:create serviceaccounts/token": "request a token for service account {dst}",
    "k8s:get secrets": "read the token secret of service account {dst}",
    "k8s:create secrets+get secrets": (
        "create a token secret bound to service account {dst} and read it"
    ),
    "sts:AssumeRoleWithWebIdentity": (
        "exchange the service-account token for role {dst} (EKS IRSA)"
    ),
    "eks-auth:AssumeRoleForPodIdentity": (
        "receive role {dst} through an EKS Pod Identity association"
    ),
    "eks:map-iam-identity": "authenticate to the cluster as {dst}",
    "eks:CreateAccessEntry+AssociateAccessPolicy": (
        "create an EKS access entry that maps itself into {dst} (cluster admin)"
    ),
    "iam.workloadIdentityUser": (
        "act as Google service account {dst} through GKE Workload Identity"
    ),
    "azure:federated-credential": (
        "act as Azure identity {dst} through its federated credential"
    ),
}


def _k8s_phrase(edge: PermissionEdge) -> str | None:
    """The phrase for a Kubernetes or workload-identity edge, if it is one."""

    if edge.action in _K8S_PHRASES:
        return _K8S_PHRASES[edge.action]
    if edge.action.startswith("k8s:create "):
        resource = edge.action.removeprefix("k8s:create ")
        return f"create {resource} that run as service account {{dst}}"
    if edge.action.startswith("k8s:impersonate"):
        return "impersonate {dst}"
    if edge.action.startswith("k8s:bind"):
        return "bind an admin ClusterRole to {dst}"
    if edge.action.startswith("k8s:escalate"):
        return "add wildcard rules to a ClusterRole bound to {dst}"
    return None


def _k8s_provenance(edge: PermissionEdge) -> str:
    parts: list[str] = []
    for ref in edge.granted_by:
        if ref.kind == "k8s-rbac" and ref.policy_id.endswith(":aws-auth"):
            parts.append("the aws-auth ConfigMap or an access entry")
        elif ref.kind == "k8s-rbac":
            role, _, rule = ref.sid.partition("#")
            parts.append(f"{ref.policy_id} granting {role} {rule}".rstrip())
        else:
            parts.append(f"statement Sid {ref.sid}")
    return "; ".join(parts) if parts else f"action {edge.action}"


def _describe_edge(edge: PermissionEdge, names: dict[str, str]) -> str:
    dst = names.get(edge.dst, edge.dst)
    provenance = _provenance(edge)

    phrase = _k8s_phrase(edge)
    if phrase is not None:
        return f"{phrase.format(dst=dst)}, allowed by {_k8s_provenance(edge)}"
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
