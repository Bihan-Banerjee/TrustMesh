"""Map escalation findings to compliance controls (CIS AWS 3.0, NIST 800-53 r5).

A framework file (``trustmesh/data/compliance/*.json``) lists control IDs, a
short title in TrustMesh's own words, and a ``match`` rule over finding fields:

- ``all``: every finding;
- ``kinds``: the finding kind (``reach-admin``, ``self-escalation``, ...);
- ``techniques`` / ``technique_prefixes``: technique ids on the path;
- ``external_source``: the path starts at an identity outside the environment;
- ``crosses_boundary``: a federated path that crosses a cloud or cluster.

A control matches a finding when any of its rules does. Frameworks may be
restricted to some clouds (CIS AWS covers AWS findings only). The result says,
per control, which findings relate to it; ``clear`` means only that TrustMesh
found no related escalation path, never that the control is met. No benchmark
text is shipped: each file links to its source.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from typing import Any

_FILES = {
    "cis-aws-3.0": "cis_aws_3_0.json",
    "nist-800-53-r5": "nist_800_53_r5.json",
}
FRAMEWORKS: tuple[str, ...] = tuple(_FILES)
_SEVERITY = ("low", "medium", "high", "critical")


class ComplianceError(ValueError):
    """An unknown framework or a malformed framework file."""


@dataclass(frozen=True)
class Control:
    control_id: str
    title: str
    match: dict[str, Any]

    def matches(self, finding: dict[str, Any], context: FindingContext) -> bool:
        rule = self.match
        if rule.get("all"):
            return True
        techniques = [str(t) for t in finding.get("technique_ids") or []]
        if finding.get("kind") in rule.get("kinds", ()):
            return True
        if set(techniques) & set(rule.get("techniques", ())):
            return True
        prefixes = tuple(rule.get("technique_prefixes", ()))
        if prefixes and any(t.startswith(prefixes) for t in techniques):
            return True
        if rule.get("external_source") and context.external_source:
            return True
        return bool(rule.get("crosses_boundary") and finding.get("crosses_boundary"))


@dataclass(frozen=True)
class Framework:
    framework_id: str
    title: str
    version: str
    source: str
    notice: str
    clouds: tuple[str, ...]
    controls: tuple[Control, ...] = field(default_factory=tuple)

    def summary(self) -> dict[str, Any]:
        return {
            "framework": self.framework_id,
            "title": self.title,
            "version": self.version,
            "source": self.source,
            "notice": self.notice,
            "controls": len(self.controls),
        }


@dataclass(frozen=True)
class FindingContext:
    cloud: str
    external_source: bool


_ALLOWED_RULES = {
    "all",
    "kinds",
    "techniques",
    "technique_prefixes",
    "external_source",
    "crosses_boundary",
}


def _parse(data: dict[str, Any]) -> Framework:
    try:
        controls = []
        for raw in data["controls"]:
            unknown = set(raw["match"]) - _ALLOWED_RULES
            if unknown:
                raise ComplianceError(
                    f"control {raw['id']}: unknown match rules {sorted(unknown)}"
                )
            controls.append(
                Control(str(raw["id"]), str(raw["title"]), dict(raw["match"]))
            )
        return Framework(
            framework_id=str(data["framework"]),
            title=str(data["title"]),
            version=str(data["version"]),
            source=str(data["source"]),
            notice=str(data["notice"]),
            clouds=tuple(str(c) for c in data["clouds"]),
            controls=tuple(controls),
        )
    except (KeyError, TypeError) as exc:
        raise ComplianceError(f"malformed framework file: {exc}") from exc


@cache
def load_framework(framework_id: str) -> Framework:
    name = _FILES.get(framework_id)
    if name is None:
        raise ComplianceError(
            f"unknown framework {framework_id!r} ({', '.join(FRAMEWORKS)})"
        )
    text = (
        resources.files("trustmesh.data")
        .joinpath("compliance")
        .joinpath(name)
        .read_text("utf-8")
    )
    return _parse(json.loads(text))


def _contexts(report: dict[str, Any]) -> dict[str, FindingContext]:
    nodes = {
        node["key"]: node.get("attributes", {})
        for node in report.get("graph", {}).get("nodes", [])
    }
    default_cloud = str(report.get("cloud", "aws"))
    out: dict[str, FindingContext] = {}
    for finding in report.get("findings", []):
        source = nodes.get(finding.get("source_id"), {})
        target = nodes.get(finding.get("target_id"), {})
        cloud = str(target.get("cloud") or source.get("cloud") or default_cloud)
        external = str(source.get("external", "")).lower() == "true"
        out[finding["id"]] = FindingContext(cloud=cloud, external_source=external)
    return out


def _max_severity(findings: list[dict[str, Any]]) -> str | None:
    ranks = [
        _SEVERITY.index(f["severity"]) for f in findings if f.get("severity") in _SEVERITY
    ]
    return _SEVERITY[max(ranks)] if ranks else None


def assess(report: dict[str, Any], framework_id: str) -> dict[str, Any]:
    """Relate a report's findings to one framework's controls."""

    framework = load_framework(framework_id)
    contexts = _contexts(report)
    # In a federated report each finding takes the cloud of its target node, so
    # an AWS-only framework covers just the paths that end in AWS.
    in_scope = [
        f
        for f in report.get("findings", [])
        if contexts[f["id"]].cloud in framework.clouds
    ]
    controls = []
    for control in framework.controls:
        related = [f for f in in_scope if control.matches(f, contexts[f["id"]])]
        open_findings = [f for f in related if not f.get("suppressed")]
        controls.append(
            {
                "id": control.control_id,
                "title": control.title,
                "status": "findings" if open_findings else "clear",
                "finding_ids": [f["id"] for f in related],
                "open": len(open_findings),
                "suppressed": len(related) - len(open_findings),
                "max_severity": _max_severity(open_findings),
            }
        )
    with_findings = sum(1 for c in controls if c["status"] == "findings")
    return {
        **framework.summary(),
        "environment_id": report.get("environment_id"),
        "findings_in_scope": len(in_scope),
        "controls_with_findings": with_findings,
        "controls_clear": len(controls) - with_findings,
        "results": controls,
    }


def assess_all(report: dict[str, Any]) -> list[dict[str, Any]]:
    return [assess(report, framework_id) for framework_id in FRAMEWORKS]


def control_index(report: dict[str, Any]) -> dict[str, list[str]]:
    """``finding id -> ["cis-aws-3.0:1.16", "nist-800-53-r5:AC-6", ...]``."""

    index: dict[str, list[str]] = {f["id"]: [] for f in report.get("findings", [])}
    for result in assess_all(report):
        for control in result["results"]:
            for finding_id in control["finding_ids"]:
                index[finding_id].append(f"{result['framework']}:{control['id']}")
    return index


def with_compliance(report: dict[str, Any]) -> dict[str, Any]:
    """Add the ``compliance`` section (every framework) to a report payload."""

    report["compliance"] = assess_all(report)
    return report
