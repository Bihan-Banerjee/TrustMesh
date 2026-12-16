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


def _suppression(fingerprint: str, suppressed: dict[str, Any] | None) -> dict[str, Any]:
    rule = (suppressed or {}).get(fingerprint)
    if rule is None:
        return {}
    return {
        "suppressions": [
            {
                "kind": "external",
                "status": "accepted",
                "justification": f"{rule.justification} (owner {rule.owner}, "
                f"expires {rule.expires.isoformat()})",
            }
        ]
    }


def findings_to_sarif(
    environment_id: str,
    scored: list[ScoredPath],
    *,
    information_uri: str = _DEFAULT_URI,
    suppressed: dict[str, Any] | None = None,
    locations: dict[str, tuple[str, int]] | None = None,
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log from scored findings.

    ``suppressed`` maps a fingerprint to its :class:`~trustmesh.suppress.Suppression`;
    those results carry a SARIF ``suppressions`` entry, so code scanning shows them
    as accepted (with the justification) instead of open.

    ``locations`` maps a fingerprint to ``(file, line)``: the source line that
    grants the path (IaC scans). Code scanning then annotates that line.
    """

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
                    "fingerprint": item.path.fingerprint(),
                    "risk_score": item.risk_score,
                    "confidence": item.confidence,
                    "severity": item.severity.value,
                    "source": item.path.source_id,
                    "target": item.path.target_id,
                    "techniques": list(item.path.technique_ids),
                    "environment": environment_id,
                },
                # The fingerprint survives policy rewording, so code-scanning UIs
                # keep tracking the same alert across runs.
                "partialFingerprints": {
                    "trustmesh/signature": item.path.finding_id(),
                    "trustmesh/fingerprint/v1": item.path.fingerprint(),
                },
                **_suppression(item.path.fingerprint(), suppressed),
                "locations": [
                    {
                        **_physical(item.path.fingerprint(), locations),
                        "logicalLocations": [
                            {
                                "fullyQualifiedName": item.path.target_id,
                                "kind": "resource",
                            }
                        ],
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


def _physical(
    fingerprint: str, locations: dict[str, tuple[str, int]] | None
) -> dict[str, Any]:
    if not locations or fingerprint not in locations:
        return {}
    uri, line = locations[fingerprint]
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": uri.replace("\\", "/")},
            "region": {"startLine": max(1, line)},
        }
    }
