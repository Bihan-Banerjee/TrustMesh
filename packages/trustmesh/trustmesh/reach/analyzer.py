"""Top-level reachability analysis for an environment.

Builds the graph, decides which identities already hold administrative
privileges, then enumerates escalation paths and sensitive-resource access for
every non-admin principal.

Administrative equivalence is defined structurally and conservatively: an
identity is admin-equivalent if the evaluator allows it to perform any action on
any resource (an ``Allow`` of ``*`` on ``*``, which is exactly AdministratorAccess
and the AWS ``AdministratorAccess`` managed policy). An identity that can only
escalate to admin is deliberately not counted as already-admin, so its escalation
path is reported rather than hidden.
"""

from __future__ import annotations

from trustmesh.graph.builder import build_graph
from trustmesh.graph.model import IdentityGraph
from trustmesh.ir.models import Environment, Identity
from trustmesh.policy.context import RequestContext
from trustmesh.policy.evaluator import evaluate
from trustmesh.reach.model import AnalysisResult
from trustmesh.reach.reachability import find_escalation_paths, find_sensitive_access


def is_admin_equivalent(env: Environment, identity: Identity) -> bool:
    """True if the identity is allowed any action on any resource."""

    return evaluate(env, identity, "*", "*").allowed


def admin_ids(env: Environment) -> set[str]:
    """The set of identity ids that already hold administrative privileges."""

    return {
        identity.identity_id
        for identity in env.identities
        if is_admin_equivalent(env, identity)
    }


def analyze(env: Environment, context: RequestContext | None = None) -> AnalysisResult:
    """Run the full reachability analysis for an environment."""

    context = context or RequestContext.empty()
    graph = build_graph(env, context)
    return analyze_graph(env, graph)


def analyze_graph(env: Environment, graph: IdentityGraph) -> AnalysisResult:
    """Run reachability against a prebuilt graph (used by the remediation simulator)."""

    admins = admin_ids(env)

    def is_admin(node_id: str) -> bool:
        return node_id in admins

    return AnalysisResult(
        environment_id=env.environment_id,
        escalation_paths=find_escalation_paths(graph, is_admin),
        sensitive_access=find_sensitive_access(graph, is_admin),
    )
