"""Render a report in any export format, and build reports from input files."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from trustmesh.suppress import Suppressions


@dataclass(frozen=True)
class Format:
    name: str
    extension: str
    media_type: str
    render: Callable[..., str]
    description: str


def _ocsf(report: dict[str, Any], **_: Any) -> str:
    from trustmesh.formats.ocsf import to_ocsf

    return json.dumps(to_ocsf(report), indent=2, sort_keys=True) + "\n"


def _asff(
    report: dict[str, Any],
    *,
    account_id: str | None = None,
    region: str = "us-east-1",
    **_: Any,
) -> str:
    from trustmesh.formats.asff import AsffError, to_asff

    if not account_id:
        raise AsffError("ASFF needs the Security Hub account id (--account-id)")
    return (
        json.dumps(to_asff(report, account_id=account_id, region=region), indent=2) + "\n"
    )


def _csv(report: dict[str, Any], **_: Any) -> str:
    from trustmesh.formats.tabular import to_csv

    return to_csv(report)


def _markdown(report: dict[str, Any], **_: Any) -> str:
    from trustmesh.formats.tabular import to_markdown

    return to_markdown(report)


def _html(report: dict[str, Any], **_: Any) -> str:
    from trustmesh.formats.html import to_html

    return to_html(report)


def _junit(report: dict[str, Any], *, fail_on: str = "high", **_: Any) -> str:
    from trustmesh.formats.junit import to_junit

    return to_junit(report, fail_on=fail_on)


def _splunk(report: dict[str, Any], *, index: str | None = None, **_: Any) -> str:
    from trustmesh.formats.splunk import hec_events

    return "".join(
        json.dumps(e, sort_keys=True) + "\n" for e in hec_events(report, index=index)
    )


def _sarif(report: dict[str, Any], **_: Any) -> str:
    return json.dumps(report_to_sarif(report), indent=2) + "\n"


FORMATS: dict[str, Format] = {
    f.name: f
    for f in (
        Format(
            "ocsf",
            "json",
            "application/json",
            _ocsf,
            "OCSF Detection Finding (class 2004) events",
        ),
        Format(
            "asff", "json", "application/json", _asff, "AWS Security Hub findings (ASFF)"
        ),
        Format("csv", "csv", "text/csv", _csv, "one row per finding"),
        Format("md", "md", "text/markdown", _markdown, "a Markdown summary"),
        Format("html", "html", "text/html", _html, "a self-contained HTML report"),
        Format(
            "junit", "xml", "application/xml", _junit, "JUnit XML for CI test reporters"
        ),
        Format(
            "splunk",
            "json",
            "application/x-ndjson",
            _splunk,
            "Splunk HEC events (one JSON per line)",
        ),
        Format("sarif", "sarif", "application/sarif+json", _sarif, "SARIF 2.1.0"),
    )
}


def render(report: dict[str, Any], fmt: str, **options: Any) -> str:
    spec = FORMATS.get(fmt)
    if spec is None:
        raise ValueError(f"unknown format {fmt!r} ({'|'.join(FORMATS)})")
    return spec.render(report, **options)


def report_to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """SARIF from a report payload (any cloud), mirroring formats.sarif."""

    from trustmesh.formats.common import rows

    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    results = []
    rules: dict[str, None] = {}
    for row in rows(report, with_controls=False):
        rule_id = row.techniques[0] if row.techniques else "privilege-escalation-path"
        rules[rule_id] = None
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": levels.get(row.severity, "warning"),
            "message": {"text": row.narrative or row.title},
            "properties": {
                "finding_id": row.id,
                "fingerprint": row.fingerprint,
                "risk_score": row.risk_score,
                "severity": row.severity,
                "source": row.source.uid,
                "target": row.target.uid,
                "techniques": row.techniques,
                "environment": report.get("environment_id"),
            },
            "partialFingerprints": {
                "trustmesh/signature": row.id,
                "trustmesh/fingerprint/v1": row.fingerprint,
            },
            "locations": [
                {
                    "logicalLocations": [
                        {"fullyQualifiedName": row.target.uid, "kind": "resource"}
                    ]
                }
            ],
        }
        if row.suppressed:
            result["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": str(row.suppressed.get("justification", "")),
                }
            ]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TrustMesh",
                        "informationUri": "https://github.com/Bihan-Banerjee/TrustMesh",
                        "rules": [{"id": r, "name": r} for r in rules],
                    }
                },
                "results": results,
            }
        ],
    }


def _mark_suppressed(
    report: dict[str, Any], suppressions: Suppressions | None
) -> dict[str, Any]:
    """Cloud and federated reports: mark findings an active suppression accepts."""

    if suppressions is None:
        return report
    from datetime import date

    today = date.today()
    for finding in report.get("findings", []):
        if finding.get("suppressed"):
            continue
        rule = suppressions.find(
            _FindingPath(finding), str(finding.get("kind", "")), today
        )
        if rule is not None:
            finding["suppressed"] = rule.to_dict()
    return report


class _FindingPath:
    """A report finding seen as the path a suppression matches against."""

    def __init__(self, finding: dict[str, Any]) -> None:
        self._finding = finding
        self.source_id = str(finding.get("source_id", ""))
        self.target_id = str(finding.get("target_id", ""))
        self.technique_ids = tuple(str(t) for t in finding.get("technique_ids") or ())

    def finding_id(self) -> str:
        return str(self._finding.get("id", ""))

    def fingerprint(self) -> str:
        return str(self._finding.get("fingerprint", ""))


def report_from_files(
    paths: list[Path], *, suppressions: Suppressions | None = None
) -> dict[str, Any]:
    """Build the report for one export (AWS, Azure, GCP, Kubernetes) or several (federated)."""

    from trustmesh.federate import build_federated_report, detect_cloud

    documents = []
    for path in paths:
        try:
            documents.append(json.loads(path.read_text(encoding="utf-8")))
        except FileNotFoundError:
            raise ValueError(f"file not found: {path}") from None
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path} is not valid JSON: {exc.msg}") from None
    if len(documents) > 1:
        return _mark_suppressed(build_federated_report(documents), suppressions)
    (document,) = documents
    cloud = detect_cloud(document)
    if cloud == "aws":
        from trustmesh.ingest.fixture import load_environment
        from trustmesh.reporting import build_report

        return build_report(load_environment(paths[0]), suppressions)
    from trustmesh.cloud.report import build_cloud_report

    return _mark_suppressed(build_cloud_report(cloud, document), suppressions)
