"""Edge cases of the shared view model and the dashboard, paths and tui commands."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest
from rich.console import Console
from typer.testing import CliRunner

from trustmesh.cli import views as cli_views
from trustmesh.cli.main import app
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.reporting import build_report
from trustmesh.views import (
    Finding,
    Grant,
    Step,
    _after,
    build_view,
    dashboard_markdown,
    statement_lines,
)

ROOT = Path(__file__).resolve().parents[2]
STARTER = ROOT / "scenarios" / "starter-org" / "environment.json"


def _invoke(*args: str) -> tuple[int, str]:
    result = CliRunner().invoke(app, list(args), env={"COLUMNS": "200", "NO_COLOR": "1"})
    return result.exit_code, result.output


def test_a_broken_suppressions_file_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".trustmesh.yml").write_text("suppressions: nope\n", "utf-8")
    code, out = _invoke("dashboard", str(STARTER))
    assert code == 2
    assert "must be a list" in out


def test_the_dashboard_counts_suppressed_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".trustmesh.yml").write_text(
        "suppressions:\n"
        "  - match: {source: 'arn:*'}\n"
        "    justification: accepted for the test\n"
        "    owner: security\n"
        "    expires: 2099-01-01\n",
        "utf-8",
    )
    code, out = _invoke("dashboard", str(STARTER))
    assert code == 0, out
    assert "suppressed)" in out


def test_no_paths_is_said_plainly(tmp_path: Path) -> None:
    env = build_starter_org()
    quiet = env.model_copy(
        update={
            "identities": [
                i.model_copy(update={"attached_policy_ids": [], "inline_policies": []})
                for i in env.identities
            ]
        }
    )
    path = tmp_path / "quiet.json"
    path.write_text(quiet.model_dump_json(), "utf-8")
    code, out = _invoke("paths", str(path))
    assert code == 0 and "No attack paths." in out


def test_conditional_steps_show_their_conditions() -> None:
    view = build_view(build_report(build_starter_org()))
    step = Step(
        "a",
        "b",
        "can-assume",
        "sts:AssumeRole",
        True,
        (Grant("p", "S1", "trust"),),
        ("aws:MultiFactorAuthPresent",),
    )
    finding = Finding(
        "f1", "high", 70.0, 0.6, "a", "b", "reach-admin", ("T1",), (step,), "n"
    )
    buffer = io.StringIO()
    Console(file=buffer, width=200, no_color=True).print(
        cli_views.path_tree(view, finding)
    )
    text = buffer.getvalue()
    assert "conditional" in text
    assert "only if aws:MultiFactorAuthPresent" in text


def test_statement_text_and_lines() -> None:
    assert cli_views.statement_text(None) == "(statement not in the report)"
    lines = statement_lines(
        {"sid": "S", "effect": "Allow", "conditions": [{"key": "aws:SourceIp"}]}
    )
    assert lines[-1].startswith("Condition ")


def test_after_ignores_a_remove_action_without_an_action() -> None:
    before = {"actions": ["iam:PassRole"]}
    assert _after("remove-action", None, before) == before


def test_markdown_dashboard_without_sensitive_access() -> None:
    report = build_report(build_starter_org())
    report["sensitive_access"] = []
    assert "## Sensitive access\n\nNone." in dashboard_markdown(build_view(report))


def test_the_tui_needs_its_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "trustmesh.tui.app", None)
    code, out = _invoke("tui", str(STARTER))
    assert code == 2
    assert "tui extra" in out


def test_json_paths_are_valid_json() -> None:
    code, out = _invoke("paths", str(STARTER), "--format", "json")
    assert code == 0
    assert isinstance(json.loads(out), list)
