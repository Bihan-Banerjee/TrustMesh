"""The what-if simulator: apply edits, re-analyze, measure the delta.

The loop TrustMesh closes is detect, decide, prove. The simulator is the proof
step: it applies a proposed change to a copy of the environment, re-runs the same
reachability analysis, and reports the measurable before and after so a fix is
never taken on faith.
"""

from __future__ import annotations

from trustmesh.ir.models import Environment
from trustmesh.reach.analyzer import analyze
from trustmesh.reach.model import AnalysisResult
from trustmesh.remediate.apply import apply_edits
from trustmesh.remediate.model import PolicyEdit, SimulationResult


def simulate(
    env: Environment,
    edits: list[PolicyEdit],
    baseline: AnalysisResult | None = None,
) -> SimulationResult:
    """Apply ``edits`` to a copy of ``env`` and measure the change in findings."""

    before = baseline or analyze(env)
    after_env = apply_edits(env, edits)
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
