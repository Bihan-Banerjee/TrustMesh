"""The shared view model and the static CLI views: dashboard, paths, graph ascii."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from typer.testing import CliRunner

from tests.tui.conftest import STARTER
from trustmesh.cli.main import app
from trustmesh.views import (
    ReportView,
    build_view,
    dashboard_data,
    edit_diff,
    layered_paths,
    short_name,
)

runner = CliRunner()
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _plain(output: str) -> str:
    return " ".join(ANSI.sub("", output).split())


def test_findings_are_sorted_by_risk_and_carry_their_steps(
    starter_view: ReportView,
) -> None:
    risks = [f.risk for f in starter_view.findings]
    assert risks == sorted(risks, reverse=True)
    two_step = starter_view.finding("tm-b92088b617")
    assert [s.verb_label for s in two_step.steps] == ["assume", "run as"]
    assert [starter_view.name_of(s.dst) for s in two_step.steps] == [
        "ci-deployer",
        "admin",
    ]
    # Each step knows the statements that grant it, from the graph edge provenance.
    grants = {g.key for s in two_step.steps for g in s.grants}
    assert "arn:aws:iam::111122223333:role/ci-deployer::trust#AllowAliceAssume" in grants
    assert all(
        statement is not None for _, statement in starter_view.statements_of(two_step)
    )


def test_search_matches_names_arns_techniques_and_ids(starter_view: ReportView) -> None:
    assert {f.id for f in starter_view.search("alice")} >= {
        "tm-00a431fc14",
        "tm-b92088b617",
    }
    assert [f.id for f in starter_view.search("passrole-lambda")] != []
    assert [f.id for f in starter_view.search("tm-fa58b11ee9")] == ["tm-fa58b11ee9"]
    assert starter_view.search("no-such-thing") == []
    assert len(starter_view.search("  ")) == len(starter_view.findings)


def test_unknown_finding_raises(starter_view: ReportView) -> None:
    with pytest.raises(KeyError):
        starter_view.finding("tm-missing")


def test_short_names() -> None:
    assert short_name("arn:aws:iam::111122223333:role/admin") == "admin"
    assert short_name("arn:aws:iam::999988887777:root") == "account 999988887777 (root)"
    assert short_name("x", {"x": "Label"}) == "Label"


def test_edit_diffs(starter_view: ReportView) -> None:
    removed = edit_diff(starter_view.edits[0])
    assert removed[0].startswith("--- ") and all(
        line.startswith("-") for line in removed[2:]
    )
    action = next(e for e in starter_view.edits if e.op == "remove-action")
    diff = edit_diff(action)
    assert any(line.startswith("-") and "iam:AttachUserPolicy" in line for line in diff)
    assert any(line.startswith(" ") and "iam:ListPolicies" in line for line in diff)


def test_layered_diagram_aligns_columns_and_is_ascii(starter_view: ReportView) -> None:
    diagram = layered_paths(starter_view)
    assert diagram.isascii()
    rows = [line for line in diagram.splitlines() if "->" in line]
    assert len(rows) == len(starter_view.findings)
    # The first arrowhead of every row lines up.
    assert len({row.index(">") for row in rows}) == 1
    assert layered_paths(starter_view, findings=[]) == "No attack paths."
    assert all(
        len(line) <= 50 for line in layered_paths(starter_view, width=50).splitlines()
    )


def test_conditional_steps_are_marked() -> None:
    report: dict[str, Any] = {
        "environment_id": "e",
        "graph": {
            "nodes": [
                {"key": "a", "attributes": {"label": "A"}},
                {"key": "b", "attributes": {"label": "B"}},
            ],
            "edges": [
                {
                    "source": "a",
                    "target": "b",
                    "attributes": {
                        "verb": "can-assume",
                        "confidence": "conditional",
                        "gating_conditions": ["aws:MultiFactorAuthPresent"],
                    },
                }
            ],
        },
        "findings": [
            {
                "id": "tm-1",
                "severity": "high",
                "risk_score": 50,
                "source_id": "a",
                "target_id": "b",
                "signature": ["a|can-assume|b|sts:AssumeRole"],
            }
        ],
    }
    view = build_view(report)
    assert view.findings[0].conditional
    assert view.findings[0].steps[0].conditions == ("aws:MultiFactorAuthPresent",)
    assert "-assume?-" in layered_paths(view)
    assert view.edits == [] and view.initial_paths == 1


def test_empty_report() -> None:
    view = build_view({"environment_id": "empty", "findings": []})
    assert view.findings == [] and view.severity_counts["critical"] == 0
    assert dashboard_data(view)["top_paths"] == []


# -- CLI --------------------------------------------------------------------------


def test_dashboard_text() -> None:
    result = runner.invoke(app, ["dashboard", str(STARTER)], env={"COLUMNS": "140"})
    assert result.exit_code == 0, result.output
    out = _plain(result.output)
    assert "6 attack paths" in out and "6 critical" in out
    assert "Sensitive access" in out and "after 4 edits" in out


def test_dashboard_json_and_md() -> None:
    result = runner.invoke(
        app, ["dashboard", str(STARTER), "--format", "json", "--top", "2"]
    )
    data = json.loads(result.output)
    assert data["findings"] == 6 and len(data["top_paths"]) == 2
    assert data["remediation"] == {
        "before": 6,
        "after": 0,
        "reduction_pct": 100.0,
        "edits": data["remediation"]["edits"],
    }
    md = runner.invoke(app, ["dashboard", str(STARTER), "-f", "md"]).output
    assert md.startswith("# TrustMesh: ") and "| Risk | Severity |" in md
    assert "\x1b[" not in md


def test_paths_views() -> None:
    one = runner.invoke(
        app, ["paths", str(STARTER), "--id", "tm-b92088b617"], env={"COLUMNS": "160"}
    )
    assert one.exit_code == 0, one.output
    out = _plain(one.output)
    assert "--assume-->" in out and "--run as-->" in out and "AllowAliceAssume" in out
    data = json.loads(runner.invoke(app, ["paths", str(STARTER), "-f", "json"]).output)
    assert len(data) == 6 and data[0]["steps"][0]["granted_by"]
    md = runner.invoke(
        app, ["paths", str(STARTER), "-f", "md", "--severity", "high"]
    ).output
    assert md.count("## CRITICAL") == 6


def test_paths_errors_name_the_options() -> None:
    bad = runner.invoke(app, ["paths", str(STARTER), "--id", "tm-nope"])
    assert bad.exit_code == 2 and "tm-fa58b11ee9" in _plain(bad.output)
    sev = runner.invoke(app, ["paths", str(STARTER), "--severity", "urgent"])
    assert sev.exit_code == 2 and "critical, high, medium, low" in _plain(sev.output)
    fmt = runner.invoke(app, ["dashboard", str(STARTER), "--format", "xml"])
    assert fmt.exit_code == 2 and "text, json, md" in _plain(fmt.output)


def test_graph_ascii() -> None:
    text = runner.invoke(app, ["graph", "ascii", str(STARTER)])
    assert (
        text.exit_code == 0 and text.output.isascii() and "partner-access" in text.output
    )
    md = runner.invoke(app, ["graph", "ascii", str(STARTER), "-f", "md"]).output
    assert "```" in md
    data = json.loads(
        runner.invoke(app, ["graph", "ascii", str(STARTER), "-f", "json"]).output
    )
    assert data["diagram"] and len(data["paths"]) == 6
    narrow = runner.invoke(app, ["graph", "ascii", str(STARTER), "--width", "10"])
    assert narrow.exit_code == 2
