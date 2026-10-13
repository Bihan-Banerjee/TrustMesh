"""The what-if simulator: apply edits, re-analyze, measure the delta.

The loop TrustMesh closes is detect, decide, prove. The simulator is the proof
step: it applies a proposed change to a copy of the environment, re-runs the same
reachability analysis, and reports the measurable before and after so a fix is
never taken on faith.
"""

from __future__ import annotations

from trustmesh.graph.incremental import rebuild_for_edit
from trustmesh.graph.model import IdentityGraph
from trustmesh.ir.models import Environment
from trustmesh.reach.analyzer import analyze, analyze_graph
from trustmesh.reach.model import AnalysisResult
from trustmesh.remediate.apply import apply_edits
from trustmesh.remediate.model import PolicyEdit, SimulationResult


def simulate(
    env: Environment,
    edits: list[PolicyEdit],
    baseline: AnalysisResult | None = None,
    *,
    baseline_graph: IdentityGraph | None = None,
) -> SimulationResult:
    """Apply ``edits`` to a copy of ``env`` and measure the change in findings.

    When ``baseline_graph`` is the graph of ``env`` and a single edit is applied,
    the after-state is computed by incrementally rebuilding only the edges the edit
    changes, which is dramatically faster on large environments than re-analyzing
    from scratch. The result is identical to the full rebuild.
    """

    before = baseline or analyze(env)
    after_env = apply_edits(env, edits)
    if baseline_graph is not None and len(edits) == 1:
        after_graph = rebuild_for_edit(baseline_graph, after_env, edits[0])
        after = analyze_graph(after_env, after_graph)
    else:
        after = analyze(after_env)

    before_sigs = {p.signature() for p in before.escalation_paths}
    after_sigs = {p.signature() for p in after.escalation_paths}
    eliminated = tuple(sorted(before_sigs - after_sigs))

    return SimulationResult(
        edits=tuple(edits),
        paths_before=len(before.escalation_paths),
        paths_after=len(after.escalation_paths),
        eliminated_signatures=eliminated,
        sources_before=len({p.source_id for p in before.escalation_paths}),
        sources_after=len({p.source_id for p in after.escalation_paths}),
        sensitive_before=len(before.sensitive_access),
        sensitive_after=len(after.sensitive_access),
    )
