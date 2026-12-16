"""``trustmesh iac``."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from trustmesh.cli.main import app
from trustmesh.ingest.fixture import dump_environment
from trustmesh.ir.models import Environment

FIXTURES = Path(__file__).parent / "fixtures"
TF = FIXTURES / "terraform"
CFN = FIXTURES / "cfn" / "template.yaml"


def _invoke(*args: str) -> tuple[int, str]:
    result = CliRunner().invoke(app, list(args), env={"COLUMNS": "200"})
    return result.exit_code, result.output


def test_terraform_gate_sarif_and_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(TF)
    sarif, out = tmp_path / "r.sarif", tmp_path / "env.json"
    code, output = _invoke(
        "iac",
        "terraform",
        "plan.json",
        "--sarif",
        str(sarif),
        "--out",
        str(out),
        "--no-suppressions",
    )
    assert code == 1, output
    assert (
        "2 value(s) could not be resolved" in output
        and "dev -> deployer main.tf:15" in output
    )
    result = json.loads(sarif.read_text("utf-8"))["runs"][0]["results"][0]
    assert result["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "main.tf"},
        "region": {"startLine": 15},
    }
    assert (
        Environment.model_validate_json(out.read_text("utf-8")).environment_id
        == "iac-terraform"
    )


def test_terraform_baseline_reports_only_new_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from trustmesh.iac import read_terraform_plan

    monkeypatch.chdir(TF)
    live = tmp_path / "live.json"
    # A live snapshot that already has everything the plan creates: nothing is new.
    dump_environment(read_terraform_plan(Path("plan.json")).environment("live"), live)
    code, output = _invoke(
        "iac",
        "terraform",
        "plan.json",
        "--baseline",
        str(live),
        "--fail-on",
        "none",
        "--no-suppressions",
    )
    assert code == 0, output
    assert "0 new since baseline live.json" in output
    # An empty live account: the plan's path is new, so the gate fails.
    empty = tmp_path / "empty.json"
    dump_environment(Environment(environment_id="live"), empty)
    code, output = _invoke(
        "iac",
        "terraform",
        "plan.json",
        "--baseline",
        str(empty),
        "--fail-on",
        "none",
        "--no-suppressions",
    )
    assert code == 1 and "1 new since baseline" in output and "main.tf:15" in output


def test_cfn(tmp_path: Path) -> None:
    code, output = _invoke(
        "iac",
        "cfn",
        str(CFN),
        "--account-id",
        "111122223333",
        "--fail-on",
        "none",
        "--no-suppressions",
    )
    assert code == 0, output
    assert "developer -> app-prod" in output and "template.yaml:" in output


def test_bad_input(tmp_path: Path) -> None:
    junk = tmp_path / "junk.json"
    junk.write_text("{}", "utf-8")
    assert _invoke("iac", "terraform", str(junk))[0] == 2
    assert _invoke("iac", "cfn", str(junk))[0] == 2
    assert _invoke("iac", "cfn", str(CFN), "--fail-on", "sometimes")[0] == 2
