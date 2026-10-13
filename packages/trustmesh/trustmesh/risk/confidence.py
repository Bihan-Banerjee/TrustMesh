"""Confidence scoring for a finding.

Confidence reflects how firmly TrustMesh believes a path is real, independent of
how damaging it would be. A path built entirely from proven edges has confidence
1.0. Each conditional edge multiplies confidence down, but by how much depends on
what gates it: a condition an attacker can satisfy from their own position (a
spoofable client attribute, a request tag, plain HTTPS) is a weak barrier and
barely dents confidence, while a real barrier (MFA, a shared secret, a source-IP
allow list, an unresolved org boundary) cuts it hard. An operator TrustMesh
cannot evaluate at all is discounted a little further, because "we could not
evaluate this rule" is weaker evidence than "we could not resolve this value".
"""

from __future__ import annotations

from trustmesh.ir.edges import EdgeConfidence
from trustmesh.reach.model import EscalationPath
from trustmesh.risk.preconditions import classify_key

_CONTROLLABLE_FACTOR = 0.92
_BARRIER_FACTOR = 0.6
_UNSUPPORTED_FACTOR = 0.85


def confidence_for(path: EscalationPath) -> float:
    """Return a confidence in [0, 1] for an escalation path."""

    confidence = 1.0
    for edge in path.edges:
        if edge.confidence is not EdgeConfidence.CONDITIONAL:
            continue
        for gating in edge.gating_conditions:
            confidence *= _factor_for_condition(gating)
    return round(confidence, 4)


def _factor_for_condition(gating: str) -> float:
    tokens = gating.split()
    key = tokens[1] if len(tokens) >= 2 else ""
    _, controllable = classify_key(key)
    factor = _CONTROLLABLE_FACTOR if controllable else _BARRIER_FACTOR
    if gating.rstrip().endswith("(unsupported)"):
        factor *= _UNSUPPORTED_FACTOR
    return factor
