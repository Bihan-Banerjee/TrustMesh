"""The composite risk scoring engine.

Each escalation path is scored on four transparent components:

- blast radius: the fraction of the environment (identities plus resources) the
  attacker controls once the escalation completes,
- target sensitivity: the most sensitive resource reachable afterward, with
  reaching administrative control treated as maximally sensitive,
- ease: shorter paths are easier to exploit, so fewer hops scores higher,
- exposure: whether the entry principal is reachable from outside the account
  (externally assumable or federated).

The weighted sum is scaled to a 0 to 100 risk score. Confidence is computed
separately (see :mod:`trustmesh.risk.confidence`).
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from typing import TYPE_CHECKING

from trustmesh.graph.model import IdentityGraph, NodeKind
from trustmesh.ir.edges import EdgeVerb
from trustmesh.ir.models import Environment
from trustmesh.reach.model import AnalysisResult, EscalationKind, EscalationPath
from trustmesh.reach.reachability import CONTROL_EDGES
from trustmesh.risk.confidence import confidence_for
from trustmesh.risk.model import (
    SENSITIVITY_WEIGHT,
    RiskComponents,
    RiskWeights,
    ScoredPath,
    Severity,
    severity_for,
    usage_boosted,
)

if TYPE_CHECKING:
    from trustmesh.usage.annotate import UsageAnalyzer
    from trustmesh.usage.model import UsageIndex

IsAdmin = Callable[[str], bool]


def score_paths(
    graph: IdentityGraph,
    env: Environment,
    result: AnalysisResult,
    is_admin: IsAdmin,
    weights: RiskWeights | None = None,
    usage: UsageIndex | UsageAnalyzer | None = None,
) -> list[ScoredPath]:
    """Score every escalation path, most severe first.

    With ``usage`` (observed CloudTrail calls), each path also carries its edge
    usage, and paths whose edges were used, or exercised in order, score higher.
    """

    from trustmesh.narrative.explain import narrate_path

    weights = weights or RiskWeights()
    analyzer = _analyzer(usage, env)
    scored = [
        _score_one(graph, env, path, is_admin, weights, narrate_path(env, path), analyzer)
        for path in result.escalation_paths
    ]
    scored.sort(key=lambda s: (-s.risk_score, -s.confidence, s.path.source_id))
    return scored


def _analyzer(
    usage: UsageIndex | UsageAnalyzer | None, env: Environment
) -> UsageAnalyzer | None:
    if usage is None:
        return None
    from trustmesh.usage.annotate import UsageAnalyzer

    if isinstance(usage, UsageAnalyzer):
        return usage
    return UsageAnalyzer(usage, env)


def _score_one(
    graph: IdentityGraph,
    env: Environment,
    path: EscalationPath,
    is_admin: IsAdmin,
    weights: RiskWeights,
    narrative: str,
    analyzer: UsageAnalyzer | None = None,
) -> ScoredPath:
    components = _components(graph, env, path, is_admin)
    raw = (
        weights.blast_radius * components.blast_radius
        + weights.target_sensitivity * components.target_sensitivity
        + weights.ease * components.ease
        + weights.exposure * components.exposure
    )
    total_weight = weights.total() or 1.0
    static = 100.0 * raw / total_weight
    path_usage = analyzer.path(path) if analyzer is not None else None
    if path_usage is None:
        risk_score = round(static, 1)
        static_score = None
    else:
        risk_score = round(usage_boosted(static, path_usage.factor), 1)
        static_score = round(static, 1)
    return ScoredPath(
        path=path,
        risk_score=risk_score,
        confidence=confidence_for(path),
        severity=severity_for(risk_score),
        components=components,
        narrative=narrative,
        usage=path_usage,
        static_score=static_score,
    )


def _components(
    graph: IdentityGraph,
    env: Environment,
    path: EscalationPath,
    is_admin: IsAdmin,
) -> RiskComponents:
    controlled = {path.source_id, path.target_id}
    controlled.update(edge.dst for edge in path.edges)

    admin_reached = path.kind is EscalationKind.SELF_ESCALATION or any(
        is_admin(node) for node in controlled
    )

    identity_ids = {n.node_id for n in graph.identities()}
    resource_ids = {n.node_id for n in graph.resources()}

    if admin_reached:
        reachable_resources = set(resource_ids)
        controlled_identities = set(identity_ids)
    else:
        reachable_resources = _reachable_resources(graph, controlled)
        controlled_identities = _control_closure(graph, controlled)

    total_nodes = len(identity_ids) + len(resource_ids)
    controlled_count = len(controlled_identities) + len(reachable_resources)
    blast = controlled_count / total_nodes if total_nodes else 0.0

    sensitivities = [
        graph.nodes[arn].attrs.get("sensitivity", "none")
        for arn in reachable_resources
        if arn in graph.nodes
    ]
    max_weight = max((SENSITIVITY_WEIGHT.get(s, 0.1) for s in sensitivities), default=0.0)
    max_sensitivity = _max_sensitivity_label(sensitivities)
    target_sensitivity = max(1.0 if admin_reached else 0.0, max_weight)

    ease = 2.0 / (path.length + 1)
    exposure = _exposure(graph, path)

    return RiskComponents(
        blast_radius=round(blast, 4),
        target_sensitivity=round(target_sensitivity, 4),
        ease=round(ease, 4),
        exposure=round(exposure, 4),
        reachable_resource_count=len(reachable_resources),
        max_sensitivity=max_sensitivity,
    )


def _reachable_resources(graph: IdentityGraph, seeds: set[str]) -> set[str]:
    controlled = _control_closure(graph, seeds)
    resources: set[str] = set()
    for node_id in controlled:
        for edge in graph.out_edges(node_id):
            if edge.verb is EdgeVerb.CAN_ACCESS:
                target = graph.nodes.get(edge.dst)
                if target is not None and target.kind is NodeKind.RESOURCE:
                    resources.add(edge.dst)
    return resources


def _control_closure(graph: IdentityGraph, seeds: set[str]) -> set[str]:
    controlled = set(seeds)
    queue: deque[str] = deque(seeds)
    while queue:
        current = queue.popleft()
        for edge in graph.out_edges(current):
            if edge.verb in CONTROL_EDGES and edge.dst not in controlled:
                controlled.add(edge.dst)
                queue.append(edge.dst)
    return {
        n
        for n in controlled
        if n in graph.nodes and graph.nodes[n].kind is NodeKind.IDENTITY
    }


def _exposure(graph: IdentityGraph, path: EscalationPath) -> float:
    nodes = [path.source_id, *(edge.dst for edge in path.edges)]
    for node_id in nodes:
        node = graph.nodes.get(node_id)
        if node is not None and node.attrs.get("externally_assumable") == "true":
            return 1.0
    return 0.5


def _max_sensitivity_label(sensitivities: list[str]) -> str:
    if not sensitivities:
        return "none"
    return max(sensitivities, key=lambda s: SENSITIVITY_WEIGHT.get(s, 0.0))


def score_environment(
    env: Environment,
    weights: RiskWeights | None = None,
    usage: UsageIndex | None = None,
) -> tuple[AnalysisResult, list[ScoredPath]]:
    """Build, analyze, and score an environment in one call."""

    from trustmesh.graph.builder import build_graph
    from trustmesh.reach.analyzer import admin_ids, analyze_graph

    graph = build_graph(env)
    admins = admin_ids(env)
    result = analyze_graph(env, graph)
    scored = score_paths(graph, env, result, lambda nid: nid in admins, weights, usage)
    return result, scored


def score_severity_counts(scored: list[ScoredPath]) -> dict[str, int]:
    """Summarize how many findings fall into each severity bucket."""

    counts = {level.value: 0 for level in Severity}
    for item in scored:
        counts[item.severity.value] += 1
    return counts
