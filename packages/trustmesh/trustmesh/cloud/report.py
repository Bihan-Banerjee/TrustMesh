"""Score, remediate, and build a report for an Azure, GCP or Kubernetes export.

The report payload matches ``trustmesh.reporting.build_report`` so the same
frontend renders all three clouds. Remediation is measured: enabling grants are
removed from a copy of the export and the analysis is re-run, greedily keeping the
removals that reduce the number of escalation paths.
"""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

from trustmesh.azure import analyze_azure, score_azure
from trustmesh.azure.rbac import normalize_scope
from trustmesh.gcp import analyze_gcp, score_gcp
from trustmesh.gcp.iam import PROJECT, SA_PREFIX
from trustmesh.graph.export import to_graphology
from trustmesh.graph.model import IdentityGraph
from trustmesh.k8s import analyze_k8s, remove_binding, score_k8s
from trustmesh.reach.report import scored_findings_to_dict
from trustmesh.risk.model import ScoredPath
from trustmesh.risk.scoring import score_severity_counts

Scorer = Callable[[dict[str, Any]], tuple[Any, list[ScoredPath]]]
GrantRemover = Callable[[dict[str, Any], str, str], dict[str, Any]]


def _remove_azure_grant(
    export: dict[str, Any], policy_id: str, sid: str
) -> dict[str, Any]:
    """Drop the role assignment(s) of role named ``sid`` at scope ``policy_id``."""

    edited = copy.deepcopy(export)
    named = {
        str(rd["id"])
        for rd in edited.get("role_definitions", [])
        if str(rd.get("name", rd["id"])) == sid
    }
    edited["role_assignments"] = [
        a
        for a in edited.get("role_assignments", [])
        if not (
            str(a.get("role_definition_id")) in named
            and normalize_scope(str(a.get("scope", ""))) == policy_id
        )
    ]
    return edited


def _gcp_binding_resource(binding: dict[str, Any]) -> str:
    raw = binding.get("resource")
    if not raw:
        return PROJECT
    text = str(raw)
    if text.lower().startswith("serviceaccount:"):
        return f"{SA_PREFIX}{text.split(':', 1)[1]}"
    if "@" in text and "/" not in text:
        return f"{SA_PREFIX}{text}"
    return PROJECT


def _remove_gcp_grant(export: dict[str, Any], policy_id: str, sid: str) -> dict[str, Any]:
    """Drop the binding of role ``sid`` at resource ``policy_id``."""

    edited = copy.deepcopy(export)
    edited["bindings"] = [
        b
        for b in edited.get("bindings", [])
        if not (str(b.get("role")) == sid and _gcp_binding_resource(b) == policy_id)
    ]
    return edited


CLOUDS: dict[str, tuple[Scorer, GrantRemover]] = {
    "azure": (score_azure, _remove_azure_grant),
    "gcp": (score_gcp, _remove_gcp_grant),
    "k8s": (score_k8s, remove_binding),
}


def score_cloud(cloud: str, export: dict[str, Any]) -> tuple[Any, list[ScoredPath]]:
    scorer, _ = _dispatch(cloud)
    return scorer(export)


def _dispatch(cloud: str) -> tuple[Scorer, GrantRemover]:
    try:
        return CLOUDS[cloud]
    except KeyError:
        raise ValueError(f"unknown cloud: {cloud}") from None


def _graph_for(cloud: str, export: dict[str, Any]) -> IdentityGraph:
    if cloud == "gcp":
        return analyze_gcp(export)[1]
    if cloud == "k8s":
        return analyze_k8s(export)[1]
    return analyze_azure(export)[1]


def _enabling_grants(scored: list[ScoredPath]) -> list[tuple[str, str]]:
    """Unique (policy_id, sid) grants that back the findings, most-covering first."""

    coverage: dict[tuple[str, str], int] = {}
    for item in scored:
        for edge in item.path.edges:
            for ref in edge.granted_by:
                coverage[(ref.policy_id, ref.sid)] = (
                    coverage.get((ref.policy_id, ref.sid), 0) + 1
                )
    return sorted(coverage, key=lambda k: (-coverage[k], k[0], k[1]))


def _remediate(
    cloud: str, export: dict[str, Any], scored: list[ScoredPath]
) -> dict[str, Any]:
    _, remover = _dispatch(cloud)
    initial = len(scored)
    current = export
    prev = initial
    steps: list[dict[str, Any]] = []
    edits: list[dict[str, str]] = []

    for policy_id, sid in _enabling_grants(scored):
        trial = remover(current, policy_id, sid)
        _, trial_scored = score_cloud(cloud, trial)
        after = len(trial_scored)
        if after < prev:
            current = trial
            steps.append(
                {
                    "edit": f"remove grant of {sid} at {policy_id}",
                    "rationale": "removes the grant that enables this escalation",
                    "paths_after": after,
                    "paths_eliminated": initial - after,
                }
            )
            edits.append({"op": "remove-grant", "policy_id": policy_id, "sid": sid})
            prev = after
        if prev == 0:
            break

    reduction = round(100.0 * (initial - prev) / initial, 1) if initial else 0.0
    return {
        "initial_paths": initial,
        "final_paths": prev,
        "reduction_pct": reduction,
        "edits": edits,
        "steps": steps,
    }


def build_cloud_report(cloud: str, export: dict[str, Any]) -> dict[str, Any]:
    """Build the full report payload (graph, findings, remediation) for a cloud."""

    result, scored = score_cloud(cloud, export)
    graph = _graph_for(cloud, export)
    findings = scored_findings_to_dict(result.environment_id, scored)["findings"]
    report: dict[str, Any] = {
        "environment_id": result.environment_id,
        "name": result.environment_id,
        "cloud": cloud,
        "graph": to_graphology(graph),
        "statements": {},
        "findings": findings,
        "severity_counts": score_severity_counts(scored),
        "sensitive_access": [
            {
                "source_id": access.source_id,
                "resource_arn": access.resource_arn,
                "sensitivity": access.sensitivity,
                "conditional": access.conditional,
            }
            for access in result.sensitive_access
        ],
        "remediation": _remediate(cloud, export, scored),
    }
    from trustmesh.compliance import with_compliance

    return with_compliance(report)
