"""AWS Security Finding Format (ASFF) for Security Hub, and BatchImportFindings.

Each finding becomes one ASFF record with a stable ``Id`` built from the
environment and fingerprint, so a re-import updates the record instead of adding
a duplicate. Severity is the TrustMesh label (``Original`` keeps the risk
score), ``Compliance.RelatedRequirements`` lists the mapped controls, and a
suppressed finding is sent with workflow status ``SUPPRESSED``. Records target
the account of the path's target when it is an AWS account, otherwise the
account given.

:func:`push_asff` imports in batches of 100 (the API's limit) with a
``boto3`` Security Hub client and reports any failed records.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from trustmesh.formats.common import Node, Row, now_utc, rows

SCHEMA_VERSION = "2018-10-08"
BATCH = 100
_ACCOUNT = re.compile(r"^\d{12}$")
_REQUIREMENT = {
    "cis-aws-3.0": "CIS AWS Foundations Benchmark v3.0.0",
    "nist-800-53-r5": "NIST.800-53.r5",
}
_TYPES = {
    "user": "AwsIamUser",
    "role": "AwsIamRole",
    "group": "AwsIamGroup",
    "policy": "AwsIamPolicy",
}


class AsffError(ValueError):
    pass


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _resource(node: Node, partition: str, region: str) -> dict[str, Any]:
    kind = _TYPES.get(node.type, "Other") if node.cloud == "aws" else "Other"
    resource: dict[str, Any] = {
        "Type": kind,
        "Id": _truncate(node.uid, 512),
        "Partition": partition,
        "Region": region,
    }
    if kind == "Other":
        resource["Details"] = {
            "Other": {"name": _truncate(node.label, 1024), "cloud": node.cloud}
        }
    return resource


def _requirement(control: str) -> str:
    framework, _, control_id = control.partition(":")
    return f"{_REQUIREMENT.get(framework, framework)} {control_id}"


def _record(
    row: Row,
    *,
    environment_id: str,
    account_id: str,
    region: str,
    partition: str,
    product_arn: str,
    stamp: str,
) -> dict[str, Any]:
    account = row.target.account if _ACCOUNT.match(row.target.account) else account_id
    record: dict[str, Any] = {
        "SchemaVersion": SCHEMA_VERSION,
        "Id": _truncate(f"trustmesh/{environment_id}/{row.fingerprint}", 512),
        "ProductArn": product_arn,
        "GeneratorId": f"trustmesh/{row.techniques[0] if row.techniques else row.finding.get('kind')}",
        "AwsAccountId": account,
        "Types": ["TTPs/Privilege Escalation"],
        "CreatedAt": stamp,
        "UpdatedAt": stamp,
        "Severity": {"Label": row.severity.upper(), "Original": f"{row.risk_score:g}"},
        "Confidence": round(row.confidence * 100),
        "Title": _truncate(row.title, 256),
        "Description": _truncate(row.narrative or row.title, 1024),
        "Resources": [
            _resource(row.target, partition, region),
            _resource(row.source, partition, region),
        ],
        "ProductFields": {
            "trustmesh/environment": environment_id,
            "trustmesh/finding_id": row.id,
            "trustmesh/fingerprint": row.fingerprint,
            "trustmesh/kind": str(row.finding.get("kind", "")),
            "trustmesh/techniques": ",".join(row.techniques),
        },
        "RecordState": "ACTIVE",
        "Workflow": {"Status": "SUPPRESSED" if row.suppressed else "NEW"},
    }
    if row.controls:
        record["Compliance"] = {
            "Status": "FAILED",
            "RelatedRequirements": [_requirement(c) for c in row.controls][:32],
        }
    if row.suppressed:
        record["Note"] = {
            "Text": _truncate(
                str(row.suppressed.get("justification", "")) or "suppressed", 512
            ),
            "UpdatedBy": _truncate(
                str(row.suppressed.get("owner", "")) or "trustmesh", 512
            ),
            "UpdatedAt": stamp,
        }
    return record


def to_asff(
    report: dict[str, Any],
    *,
    account_id: str,
    region: str = "us-east-1",
    partition: str = "aws",
    product_arn: str | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    if not _ACCOUNT.match(account_id):
        raise AsffError("account_id must be a 12-digit AWS account id")
    arn = (
        product_arn
        or f"arn:{partition}:securityhub:{region}:{account_id}:product/{account_id}/default"
    )
    stamp = now_utc(now).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    environment_id = str(report.get("environment_id", ""))
    return [
        _record(
            row,
            environment_id=environment_id,
            account_id=account_id,
            region=region,
            partition=partition,
            product_arn=arn,
            stamp=stamp,
        )
        for row in rows(report)
    ]


def push_asff(findings: list[dict[str, Any]], client: Any) -> dict[str, Any]:
    """BatchImportFindings in batches of 100; return the counts and failures."""

    imported = 0
    failed: list[dict[str, Any]] = []
    for start in range(0, len(findings), BATCH):
        batch = findings[start : start + BATCH]
        response = client.batch_import_findings(Findings=batch)
        imported += int(response.get("SuccessCount", 0))
        failed.extend(response.get("FailedFindings", []))
    return {"imported": imported, "failed": failed}
