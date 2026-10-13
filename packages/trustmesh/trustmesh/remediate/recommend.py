"""Recommend concrete remediations, and build a least-privilege plan.

For each finding, the recommender picks the granting statement whose removal
breaks the most escalation paths across the whole environment, then chooses the
least invasive edit that still breaks the path: remove a single over-broad action
if the statement lists several, otherwise remove the statement. Trust statements
are removed outright, since a trust entry is the unit of assume-role permission.

``build_plan`` greedily applies the highest-coverage edits, simulating after each
one and keeping only edits that actually reduce the number of escalation paths,
until none remain. The result is the quantified headline: escalation paths
reduced from N to M.
"""

from __future__ import annotations

from collections import defaultdict

from trustmesh.graph.builder import build_graph
from trustmesh.graph.incremental import rebuild_for_edit
from trustmesh.ir.edges import PermissionEdge
from trustmesh.ir.models import Environment
from trustmesh.reach.analyzer import admin_ids, analyze_graph
from trustmesh.reach.techniques import technique_by_id
from trustmesh.remediate.apply import apply_edits, get_statement
from trustmesh.remediate.model import (
    EditKind,
    PolicyEdit,
    Recommendation,
    RemediationPlan,
    RemediationStep,
    SimulationResult,
)
from trustmesh.risk import ScoredPath, score_paths


def recommend(env: Environment, scored: list[ScoredPath]) -> list[Recommendation]:
    """Produce one recommendation per scored finding."""

    coverage = _coverage_map(scored)
    recommendations: list[Recommendation] = []
    for item in scored:
        candidate = _best_statement(item, coverage)
        if candidate is None:
            continue
        policy_id, sid, edge = candidate
        edit = _edit_for(env, policy_id, sid, edge)
        technique_id = item.path.technique_ids[0] if item.path.technique_ids else ""
        recommendations.append(
            Recommendation(
                source_id=item.path.source_id,
                finding_signature=item.path.signature(),
                technique_id=technique_id,
                edit=edit,
                rationale=_rationale(edit, technique_id),
                coverage=len(coverage[(policy_id, sid)]),
            )
        )
    return recommendations


def build_plan(env: Environment, weights=None) -> RemediationPlan:  # type: ignore[no-untyped-def]
    """Greedily select edits that drive escalation paths to zero.

    The baseline graph is built once and each candidate edit is simulated by
    incrementally rebuilding only the edges it changes, so the plan scales to large
    environments without re-analyzing the whole graph per candidate.
    """

    base_graph = build_graph(env)
    baseline = analyze_graph(env, base_graph)
    admins = admin_ids(env)
    scored = score_paths(base_graph, env, baseline, admins.__contains__, weights)
    initial = len(baseline.escalation_paths)
    recommendations = recommend(env, scored)

    # Deduplicate edits, keeping the highest-coverage instance, ordered so the
    # broadest fixes are tried first.
    unique: dict[tuple[str, str, str, str | None], Recommendation] = {}
    for rec in recommendations:
        key = (rec.edit.kind.value, rec.edit.policy_id, rec.edit.sid, rec.edit.action)
        current = unique.get(key)
        if current is None or rec.coverage > current.coverage:
            unique[key] = rec
    ordered = sorted(
        unique.values(),
        key=lambda r: (-r.coverage, r.edit.policy_id, r.edit.sid),
    )

    before_sigs = {p.signature() for p in baseline.escalation_paths}
    sources_before = len({p.source_id for p in baseline.escalation_paths})
    sensitive_before = len(baseline.sensitive_access)

    steps: list[RemediationStep] = []
    applied: list[PolicyEdit] = []
    current_env = env
    current_graph = base_graph
    prev_paths = initial
    for rec in ordered:
        trial_env = apply_edits(current_env, [rec.edit])
        trial_graph = rebuild_for_edit(current_graph, trial_env, rec.edit)
        after = analyze_graph(trial_env, trial_graph)
        after_paths = len(after.escalation_paths)
        if after_paths < prev_paths:
            applied = [*applied, rec.edit]
            current_env = trial_env
            current_graph = trial_graph
            prev_paths = after_paths
            after_sigs = {p.signature() for p in after.escalation_paths}
            result = SimulationResult(
                edits=tuple(applied),
                paths_before=initial,
                paths_after=after_paths,
                eliminated_signatures=tuple(sorted(before_sigs - after_sigs)),
                sources_before=sources_before,
                sources_after=len({p.source_id for p in after.escalation_paths}),
                sensitive_before=sensitive_before,
                sensitive_after=len(after.sensitive_access),
            )
            steps.append(
                RemediationStep(edit=rec.edit, rationale=rec.rationale, result=result)
            )
        if prev_paths == 0:
            break

    return RemediationPlan(
        environment_id=env.environment_id,
        initial_paths=initial,
        final_paths=prev_paths,
        steps=steps,
    )


def _coverage_map(
    scored: list[ScoredPath],
) -> dict[tuple[str, str], set[tuple[str, ...]]]:
    coverage: dict[tuple[str, str], set[tuple[str, ...]]] = defaultdict(set)
    for item in scored:
        for edge in item.path.edges:
            for ref in edge.granted_by:
                coverage[(ref.policy_id, ref.sid)].add(item.path.signature())
    return coverage


def _best_statement(
    item: ScoredPath, coverage: dict[tuple[str, str], set[tuple[str, ...]]]
) -> tuple[str, str, PermissionEdge] | None:
    candidates: list[tuple[str, str, PermissionEdge]] = [
        (ref.policy_id, ref.sid, edge)
        for edge in item.path.edges
        for ref in edge.granted_by
    ]
    if not candidates:
        return None
    return max(
        candidates,
        key=lambda c: (len(coverage[(c[0], c[1])]), c[1], c[0]),
    )


def _edit_for(
    env: Environment, policy_id: str, sid: str, edge: PermissionEdge
) -> PolicyEdit:
    statement = get_statement(env, policy_id, sid)
    if statement is None:
        return PolicyEdit(EditKind.REMOVE_STATEMENT, policy_id, sid)

    enabling = _enabling_action(statement.actions, edge)
    if enabling is not None and len(statement.actions) > 1:
        return PolicyEdit(EditKind.REMOVE_ACTION, policy_id, sid, action=enabling)
    return PolicyEdit(EditKind.REMOVE_STATEMENT, policy_id, sid)


def _enabling_action(actions: list[str], edge: PermissionEdge) -> str | None:
    for part in edge.action.split("+"):
        if part in actions:
            return part
    return None


def _rationale(edit: PolicyEdit, technique_id: str) -> str:
    technique = technique_by_id(technique_id)
    impact = technique.impact if technique is not None else "an escalation path"
    return f"{edit.describe().capitalize()}; it enables {impact}."
