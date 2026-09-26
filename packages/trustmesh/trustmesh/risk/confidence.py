"""Confidence scoring for a finding.

Confidence reflects how firmly TrustMesh believes a path is real, independent of
how damaging it would be. A path built entirely from proven edges has confidence
1.0. Each conditional edge (one gated by a condition that could not be evaluated
at analysis time) multiplies confidence down, and edges gated by an operator
TrustMesh does not support are discounted a little further, because "we could not
evaluate this rule" is weaker evidence than "we could not resolve this value".
"""

from __future__ import annotations

from trustmesh.ir.edges import EdgeConfidence
from trustmesh.reach.model import EscalationPath

_CONDITIONAL_FACTOR = 0.7
_UNSUPPORTED_FACTOR = 0.85


def confidence_for(path: EscalationPath) -> float:
    """Return a confidence in [0, 1] for an escalation path."""

    confidence = 1.0
    for edge in path.edges:
        if edge.confidence is EdgeConfidence.CONDITIONAL:
            confidence *= _CONDITIONAL_FACTOR
            if any("unsupported" in cond for cond in edge.gating_conditions):
                confidence *= _UNSUPPORTED_FACTOR
    return round(confidence, 4)
