"""JUnit XML for CI test reporters: one test case per finding.

A finding at or above ``fail_on`` is a failure; one below it passes; a
suppressed finding is skipped with its justification. CI systems that render
JUnit (GitLab, Jenkins, Azure Pipelines, CircleCI) then show each escalation
path as a failing test.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from trustmesh.formats.common import SEVERITIES, rows


def to_junit(report: dict[str, Any], *, fail_on: str = "high") -> str:
    if fail_on not in SEVERITIES:
        raise ValueError(f"fail_on must be one of {', '.join(SEVERITIES)}")
    floor = SEVERITIES.index(fail_on)
    items = rows(report)
    environment = str(report.get("environment_id", ""))
    suite = ET.Element(
        "testsuite",
        name=f"trustmesh.{environment}",
        tests=str(len(items)),
        time="0",
    )
    failures = skipped = 0
    for row in items:
        case = ET.SubElement(
            suite,
            "testcase",
            classname=f"trustmesh.{environment}.{row.severity}",
            name=f"{row.id} {row.source.label} -> {row.target.label}",
            time="0",
        )
        if row.suppressed:
            skipped += 1
            ET.SubElement(
                case,
                "skipped",
                message=f"suppressed: {row.suppressed.get('justification', '')}",
            )
        elif SEVERITIES.index(row.severity) >= floor:
            failures += 1
            failure = ET.SubElement(
                case,
                "failure",
                message=f"{row.severity} escalation path (risk {row.risk_score:g})",
                type="trustmesh.escalation",
            )
            failure.text = row.narrative
        props = ET.SubElement(case, "properties")
        for key, value in (
            ("fingerprint", row.fingerprint),
            ("techniques", ",".join(row.techniques)),
            ("controls", ",".join(row.controls)),
        ):
            ET.SubElement(props, "property", name=key, value=value)
    suite.set("failures", str(failures))
    suite.set("skipped", str(skipped))
    suite.set("errors", "0")
    suites = ET.Element(
        "testsuites", name="TrustMesh", tests=str(len(items)), failures=str(failures)
    )
    suites.append(suite)
    ET.indent(suites)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        + ET.tostring(suites, encoding="unicode")
        + "\n"
    )
