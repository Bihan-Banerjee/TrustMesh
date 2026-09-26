"""Reachability and escalation-technique analysis."""

from __future__ import annotations

from trustmesh.reach.analyzer import analyze, analyze_graph, is_admin_equivalent
from trustmesh.reach.model import (
    AnalysisResult,
    EscalationKind,
    EscalationPath,
    SensitiveAccess,
)
from trustmesh.reach.reachability import find_escalation_paths, find_sensitive_access
from trustmesh.reach.techniques import TECHNIQUES, Technique, match_edge, technique_by_id

__all__ = [
    "TECHNIQUES",
    "AnalysisResult",
    "EscalationKind",
    "EscalationPath",
    "SensitiveAccess",
    "Technique",
    "analyze",
    "analyze_graph",
    "find_escalation_paths",
    "find_sensitive_access",
    "is_admin_equivalent",
    "match_edge",
    "technique_by_id",
]
