"""Emit findings as SARIF 2.1.0 so they light up in GitHub code scanning.

SARIF is the format GitHub's Security tab ingests, so emitting it is what lets a
CI policy gate surface escalation paths as annotations on a pull request. Each
finding becomes a result, keyed by its technique as the rule id, with the risk
score and provenance in properties. The shape matches the frontend exporter so the
two never drift.
"""

from __future__ import annotations

from typing import Any

from trustmesh.risk.model import ScoredPath

_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}

_DEFAULT_URI = "https://github.com/Bihan-Banerjee/TrustMesh"


def findings_to_sarif(
    environment_id: str,
    scored: list[ScoredPath],
    *,
    information_uri: str = _DEFAULT_URI,
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log from scored findings."""

    rule_ids: dict[str, None] = {}
    results: list[dict[str, Any]] = []
    for item in scored:
        rule_id = (
            item.path.technique_ids[0]
            if item.path.technique_ids
            else ("privilege-escalation-path")
        )
        rule_ids[rule_id] = None
        results.append(
            {
                "ruleId": rule_id,
                "level": _LEVEL.get(item.severity.value, "warning"),
                "message": {"text": item.narrative},
                "properties": {
                    "finding_id": item.path.finding_id(),
                    "risk_score": item.risk_score,
                    "confidence": item.confidence,
                    "severity": item.severity.value,
                    "source": item.path.source_id,
                    "target": item.path.target_id,
                    "techniques": list(item.path.technique_ids),
                    "environment": environment_id,
                },
                "partialFingerprints": {"trustmesh/signature": item.path.finding_id()},
                "locations": [
                    {
                        "logicalLocations": [
                            {
                                "fullyQualifiedName": item.path.target_id,
                                "kind": "resource",
                            }
                        ]
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TrustMesh",
                        "informationUri": information_uri,
                        "rules": [{"id": rid, "name": rid} for rid in rule_ids],
                    }
                },
                "results": results,
            }
        ],
    }
