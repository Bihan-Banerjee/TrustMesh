"""Tests for the CLI, focused on the finding-id and the ``explain`` command.

The finding id is a stable handle that ``trustmesh analyze`` prints and
``trustmesh explain`` resolves back to a single path, so a reviewer can quote an
id in a ticket and recover the exact provenance later.
"""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from trustmesh.cli.main import app
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.reach import analyze
from trustmesh.reach.model import compute_finding_id

ENV = (
    Path(__file__).resolve().parents[2] / "scenarios" / "starter-org" / "environment.json"
)

runner = CliRunner()


def _first_finding_id() -> str:
    result = analyze(build_starter_org())
    return result.escalation_paths[0].finding_id()


def test_finding_id_is_stable_and_prefixed() -> None:
    sig = ("a|can-assume|b|sts:AssumeRole",)
    assert compute_finding_id(sig) == compute_finding_id(sig)
    assert compute_finding_id(sig).startswith("tm-")
    assert compute_finding_id(sig) != compute_finding_id(("different",))


def test_analyze_prints_finding_ids() -> None:
    result = runner.invoke(app, ["analyze", str(ENV)])
    assert result.exit_code == 0
    assert "tm-" in result.stdout


def test_explain_lists_findings_without_id() -> None:
    result = runner.invoke(app, ["explain", str(ENV)])
    assert result.exit_code == 0
    assert "tm-" in result.stdout


def test_explain_resolves_a_finding_id() -> None:
    fid = _first_finding_id()
    result = runner.invoke(app, ["explain", str(ENV), fid])
    assert result.exit_code == 0
    assert "Provenance chain" in result.stdout
    assert "administrative access" in result.stdout


def test_explain_accepts_a_prefix() -> None:
    fid = _first_finding_id()
    result = runner.invoke(app, ["explain", str(ENV), fid[:6]])
    assert result.exit_code == 0
    assert "Provenance chain" in result.stdout


def test_explain_rejects_unknown_id() -> None:
    result = runner.invoke(app, ["explain", str(ENV), "tm-zzzzzzzzzz"])
    assert result.exit_code != 0


ALICE = "arn:aws:iam::111122223333:user/alice"


def test_why_allows_and_names_the_statement() -> None:
    result = runner.invoke(app, ["why", str(ENV), ALICE, "iam:AttachUserPolicy", ALICE])
    assert result.exit_code == 0
    assert "ALLOWED" in result.stdout
    assert "SelfAttach" in result.stdout


def test_why_resolves_a_principal_by_name() -> None:
    result = runner.invoke(app, ["why", str(ENV), "alice", "iam:AttachUserPolicy", ALICE])
    assert result.exit_code == 0
    assert "ALLOWED" in result.stdout


def test_why_reports_a_denied_action() -> None:
    result = runner.invoke(app, ["why", str(ENV), ALICE, "dynamodb:DeleteTable", "*"])
    assert result.exit_code == 0
    assert "DENIED" in result.stdout


def test_why_rejects_unknown_principal() -> None:
    result = runner.invoke(app, ["why", str(ENV), "ghost", "s3:GetObject", "*"])
    assert result.exit_code != 0
