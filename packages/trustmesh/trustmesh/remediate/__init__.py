"""Remediation: recommend fixes, simulate them, and emit diff artifacts."""

from __future__ import annotations

from trustmesh.remediate.apply import apply_edits, get_statement, resolve_statements
from trustmesh.remediate.diff import to_json_patch, to_unified_diff
from trustmesh.remediate.model import (
    EditKind,
    PolicyEdit,
    Recommendation,
    RemediationPlan,
    RemediationStep,
    SimulationResult,
)
from trustmesh.remediate.pull_request import build_pr_artifacts, build_pr_body
from trustmesh.remediate.recommend import build_plan, recommend
from trustmesh.remediate.simulator import simulate

__all__ = [
    "EditKind",
    "PolicyEdit",
    "Recommendation",
    "RemediationPlan",
    "RemediationStep",
    "SimulationResult",
    "apply_edits",
    "build_plan",
    "build_pr_artifacts",
    "build_pr_body",
    "get_statement",
    "recommend",
    "resolve_statements",
    "simulate",
    "to_json_patch",
    "to_unified_diff",
]
