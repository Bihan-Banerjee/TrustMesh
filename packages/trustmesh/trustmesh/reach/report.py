"""Serialize analysis results to a stable JSON shape.

Used by the CLI (``trustmesh analyze``), by the golden regression fixtures, and
later by the API. The shape is deterministic (sorted, provenance included) so it
can be diffed in CI and consumed by the frontend.
"""

from __future__ import annotations

from typing import Any

from trustmesh.ir.edges import PermissionEdge
from trustmesh.reach.model import AnalysisResult, EscalationPath, SensitiveAccess


def edge_to_dict(edge: PermissionEdge) -> dict[str, Any]:
    return {
        "src": edge.src,
        "dst": edge.dst,
        "verb": edge.verb.value,
        "action": edge.action,
        "confidence": edge.confidence.value,
        "granted_by": [
            {"policy_id": ref.policy_id, "sid": ref.sid, "kind": ref.kind}
            for ref in edge.granted_by
        ],
        "gating_conditions": list(edge.gating_conditions),
    }


def path_to_dict(path: EscalationPath) -> dict[str, Any]:
    return {
        "source_id": path.source_id,
        "target_id": path.target_id,
        "kind": path.kind.value,
        "length": path.length,
        "conditional": path.conditional,
        "technique_ids": list(path.technique_ids),
        "signature": list(path.signature()),
        "edges": [edge_to_dict(e) for e in path.edges],
    }


def sensitive_to_dict(access: SensitiveAccess) -> dict[str, Any]:
    return {
        "source_id": access.source_id,
        "resource_arn": access.resource_arn,
        "sensitivity": access.sensitivity,
        "conditional": access.conditional,
        "via": [edge_to_dict(e) for e in access.via],
        "access_edge": edge_to_dict(access.access_edge),
    }


def result_to_dict(
    result: AnalysisResult, *, include_provenance: bool = True
) -> dict[str, Any]:
    """Serialize an AnalysisResult. Golden fixtures omit provenance for stability."""

    paths = [path_to_dict(p) for p in result.escalation_paths]
    sensitive = [sensitive_to_dict(a) for a in result.sensitive_access]
    if not include_provenance:
        paths = [_strip(p) for p in paths]
        sensitive = [_strip(a) for a in sensitive]
    return {
        "environment_id": result.environment_id,
        "escalation_paths": paths,
        "sensitive_access": sensitive,
    }


def _strip(entry: dict[str, Any]) -> dict[str, Any]:
    stripped = {
        k: v for k, v in entry.items() if k not in ("edges", "via", "access_edge")
    }
    return stripped


def scored_path_to_dict(scored: Any) -> dict[str, Any]:
    """Serialize a ScoredPath. Imported lazily to avoid a risk dependency here."""

    from trustmesh.risk.preconditions import preconditions_for

    components = scored.components
    preconditions = [
        {
            "operator": pc.operator,
            "key": pc.key,
            "category": pc.category,
            "attacker_controllable": pc.attacker_controllable,
        }
        for pc in preconditions_for(scored.path)
    ]
    payload = _scored_payload(scored, components, preconditions)
    usage = getattr(scored, "usage", None)
    if usage is not None:
        payload["usage"] = {**usage.to_dict(), "static_score": scored.static_score}
    return payload


def _scored_payload(
    scored: Any, components: Any, preconditions: list[dict[str, Any]]
) -> dict[str, Any]:
    return {
        "id": scored.path.finding_id(),
        "fingerprint": scored.path.fingerprint(),
        "risk_score": scored.risk_score,
        "severity": scored.severity.value,
        "confidence": scored.confidence,
        "source_id": scored.path.source_id,
        "target_id": scored.path.target_id,
        "kind": scored.path.kind.value,
        "length": scored.path.length,
        "technique_ids": list(scored.path.technique_ids),
        "signature": list(scored.path.signature()),
        "components": {
            "blast_radius": components.blast_radius,
            "target_sensitivity": components.target_sensitivity,
            "ease": components.ease,
            "exposure": components.exposure,
            "reachable_resource_count": components.reachable_resource_count,
            "max_sensitivity": components.max_sensitivity,
        },
        "preconditions": preconditions,
        "narrative": scored.narrative,
    }


def scored_findings_to_dict(environment_id: str, scored: list[Any]) -> dict[str, Any]:
    """Serialize the ranked, scored findings for an environment."""

    return {
        "environment_id": environment_id,
        "findings": [scored_path_to_dict(s) for s in scored],
    }
