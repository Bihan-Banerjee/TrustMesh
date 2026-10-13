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


def test_azure_command_finds_escalations(tmp_path: Path) -> None:
    import json

    export = {
        "subscription_id": "sub-1",
        "role_definitions": [
            {"id": "owner", "name": "Owner", "actions": ["*"], "not_actions": []},
            {
                "id": "uaa",
                "name": "User Access Administrator",
                "actions": ["Microsoft.Authorization/*"],
                "not_actions": [],
            },
        ],
        "principals": [
            {"id": "u1", "name": "owner-user", "type": "User"},
            {"id": "u2", "name": "uaa-user", "type": "User"},
        ],
        "role_assignments": [
            {
                "principal_id": "u1",
                "role_definition_id": "owner",
                "scope": "/subscriptions/sub-1",
            },
            {
                "principal_id": "u2",
                "role_definition_id": "uaa",
                "scope": "/subscriptions/sub-1",
            },
        ],
    }
    path = tmp_path / "azure.json"
    path.write_text(json.dumps(export), encoding="utf-8")
    result = runner.invoke(app, ["azure", str(path)])
    assert result.exit_code == 0
    assert "uaa-user" in result.stdout


def test_validate_command_reports_unused(tmp_path: Path) -> None:
    import json

    export = {
        "principals": [
            {
                "id": "arn:aws:iam::111122223333:role/ci-deployer",
                "services": [{"service": "iam", "last_authenticated": None}],
            }
        ]
    }
    path = tmp_path / "advisor.json"
    path.write_text(json.dumps(export), encoding="utf-8")
    result = runner.invoke(app, ["validate", str(ENV), "--last-accessed", str(path)])
    assert result.exit_code == 0
    assert "Unused service permissions" in result.stdout


def test_validate_requires_a_source() -> None:
    result = runner.invoke(app, ["validate", str(ENV)])
    assert result.exit_code != 0


TRUST_ABUSE = (
    Path(__file__).resolve().parents[2] / "scenarios" / "trust-abuse" / "environment.json"
)


def test_check_fails_on_criticals() -> None:
    result = runner.invoke(app, ["check", str(ENV)])
    assert result.exit_code == 1
    assert "POLICY GATE FAILED" in result.stdout


def test_check_passes_with_no_baseline_and_none_threshold() -> None:
    result = runner.invoke(app, ["check", str(ENV), "--fail-on", "none"])
    assert result.exit_code == 0
    assert "POLICY GATE PASSED" in result.stdout


def test_check_fails_on_new_paths_vs_baseline() -> None:
    # trust-abuse's paths are absent from starter-org, so all are "new".
    result = runner.invoke(
        app,
        ["check", str(TRUST_ABUSE), "--baseline", str(ENV), "--fail-on", "none"],
    )
    assert result.exit_code == 1
    assert "NEW" in result.stdout


def test_check_passes_when_baseline_matches() -> None:
    result = runner.invoke(
        app, ["check", str(ENV), "--baseline", str(ENV), "--fail-on", "none"]
    )
    assert result.exit_code == 0
    assert "POLICY GATE PASSED" in result.stdout


def test_check_writes_sarif(tmp_path: Path) -> None:
    import json

    out = tmp_path / "findings.sarif"
    runner.invoke(app, ["check", str(ENV), "--fail-on", "none", "--sarif", str(out)])
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["results"]
