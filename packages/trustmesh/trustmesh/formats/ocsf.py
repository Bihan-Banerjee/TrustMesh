"""OCSF Detection Finding (class 2004) events, one per finding.

Each event is a ``Create`` activity in the Findings category, carrying the
finding's fingerprint as ``finding_info.uid`` (so a SIEM folds repeats), the
MITRE ATT&CK Privilege Escalation tactic, the path's source and target as
resources, and TrustMesh-specific fields (techniques, related compliance
controls) under ``unmapped``. A suppressed finding has status ``Suppressed``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from trustmesh.formats.common import Node, Row, now_utc, product_version, rows

OCSF_VERSION = "1.3.0"
CLASS_UID = 2004
CATEGORY_UID = 2
ACTIVITY_CREATE = 1
SEVERITY_ID = {"low": 2, "medium": 3, "high": 4, "critical": 5}
RISK_LEVEL_ID = {"low": 1, "medium": 2, "high": 3, "critical": 4}
STATUS_NEW, STATUS_SUPPRESSED = 1, 3
PROVIDERS = {"aws": "AWS", "azure": "Azure", "gcp": "GCP", "k8s": "Kubernetes"}


def _resource(node: Node, role: str) -> dict[str, Any]:
    resource: dict[str, Any] = {
        "uid": node.uid,
        "name": node.label,
        "type": node.type,
        "labels": [role],
    }
    if node.cloud == "aws":
        # An AWS partition name; other providers have no equivalent.
        resource["cloud_partition"] = "aws"
    if node.account:
        resource["owner"] = {"account": {"uid": node.account}}
    return resource


def _event(row: Row, environment_id: str, millis: int) -> dict[str, Any]:
    suppressed = row.suppressed
    severity = row.severity if row.severity in SEVERITY_ID else "medium"
    event: dict[str, Any] = {
        "activity_id": ACTIVITY_CREATE,
        "activity_name": "Create",
        "category_uid": CATEGORY_UID,
        "category_name": "Findings",
        "class_uid": CLASS_UID,
        "class_name": "Detection Finding",
        "type_uid": CLASS_UID * 100 + ACTIVITY_CREATE,
        "type_name": "Detection Finding: Create",
        "severity_id": SEVERITY_ID[severity],
        "severity": severity.capitalize(),
        "status_id": STATUS_SUPPRESSED if suppressed else STATUS_NEW,
        "status": "Suppressed" if suppressed else "New",
        "time": millis,
        "message": row.title,
        "risk_score": round(row.risk_score),
        "risk_level_id": RISK_LEVEL_ID[severity],
        "risk_level": severity.capitalize(),
        "confidence_score": round(row.confidence * 100),
        "finding_info": {
            "uid": row.fingerprint,
            "title": row.title,
            "desc": row.narrative,
            "types": ["Privilege Escalation"],
            "created_time": millis,
            "analytic": {
                "uid": row.techniques[0]
                if row.techniques
                else str(row.finding.get("kind")),
                "name": row.techniques[0]
                if row.techniques
                else str(row.finding.get("kind")),
                "type_id": 1,
                "type": "Rule",
            },
            "attacks": [
                {
                    "tactic": {"uid": "TA0004", "name": "Privilege Escalation"},
                    "version": "15",
                }
            ],
        },
        "metadata": {
            "version": OCSF_VERSION,
            "uid": row.id,
            "product": {
                "name": "TrustMesh",
                "vendor_name": "TrustMesh",
                "version": product_version(),
            },
        },
        "resources": [_resource(row.source, "source"), _resource(row.target, "target")],
        "unmapped": {
            "environment_id": environment_id,
            "kind": row.finding.get("kind"),
            "techniques": row.techniques,
            "path_length": row.finding.get("length"),
            "controls": list(row.controls),
        },
    }
    provider = PROVIDERS.get(row.target.cloud)
    if provider:
        cloud: dict[str, Any] = {"provider": provider}
        if row.target.account:
            cloud["account"] = {"uid": row.target.account}
        event["cloud"] = cloud
    if suppressed:
        event["status_detail"] = (
            f"{suppressed.get('justification', '')} (owner {suppressed.get('owner', '')}, "
            f"expires {suppressed.get('expires', '')})"
        )
    return event


def to_ocsf(
    report: dict[str, Any], *, now: datetime | None = None
) -> list[dict[str, Any]]:
    millis = int(now_utc(now).timestamp() * 1000)
    environment_id = str(report.get("environment_id", ""))
    return [_event(row, environment_id, millis) for row in rows(report)]
