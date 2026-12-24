"""Edge cases of the smaller CLI commands: keys, db, export, usage, render,
catalog, federation, iac and serve."""

from __future__ import annotations

import io
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from trustmesh.cli.main import app

ROOT = Path(__file__).resolve().parents[2]
STARTER = ROOT / "scenarios" / "starter-org" / "environment.json"
EKS = ROOT / "scenarios" / "eks-irsa-escalation"


def _cli(
    *args: str, env: dict[str, str] | None = None, stdin: str | None = None
) -> tuple[int, str]:
    result = CliRunner().invoke(
        app,
        list(args),
        input=stdin,
        env={"COLUMNS": "200", "NO_COLOR": "1", **(env or {})},
    )
    plain = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    return result.exit_code, " ".join(plain.split())


# -- keys -----------------------------------------------------------------------


def test_keys_hash_rejects_empty_input_and_bad_tenants() -> None:
    assert _cli("keys", "hash", "--tenant", "team-a", stdin="\n")[0] == 2
    code, out = _cli("keys", "hash", "--tenant", "bad tenant!", stdin="tm_abc\n")
    assert code == 2 and "--tenant" in out


def test_keys_hash_prompts_on_a_terminal(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from trustmesh.cli import keys

    fake = SimpleNamespace(isatty=lambda: True, readline=lambda: "tm_abc\n")
    monkeypatch.setattr(keys.sys, "stdin", fake)
    keys.keys_hash(tenant="team-a")
    captured = capsys.readouterr()
    assert "Paste the key" in captured.err
    assert captured.out.strip().endswith(":team-a")


# -- db -------------------------------------------------------------------------


def test_db_status_after_an_upgrade(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'tm.db'}"
    assert _cli("db", "upgrade", "--url", url)[0] == 0
    code, out = _cli("db", "status", "--url", url)
    assert code == 0 and "up to date" in out


# -- export and compliance --------------------------------------------------------


def test_asff_push_failures_exit_non_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    import boto3

    from trustmesh.formats import asff

    monkeypatch.setattr(
        boto3, "Session", lambda **kw: SimpleNamespace(client=lambda s: None)
    )
    monkeypatch.setattr(
        asff,
        "push_asff",
        lambda findings, client: {
            "imported": 1,
            "failed": [
                {"Id": "f1", "ErrorCode": "Throttled", "ErrorMessage": "slow down"}
            ],
        },
    )
    code, out = _cli(
        "export", str(STARTER), "-f", "asff", "--push", "--account-id", "111122223333"
    )
    assert code == 1
    assert "failed f1: Throttled slow down" in out


def test_asff_push_needs_boto3(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "boto3", None)
    code, out = _cli(
        "export", str(STARTER), "-f", "asff", "--push", "--account-id", "111122223333"
    )
    assert code == 2 and "trustmesh[aws]" in out


def test_compliance_writes_the_mapping(tmp_path: Path) -> None:
    out_file = tmp_path / "mapping.json"
    code, out = _cli("compliance", str(STARTER), "--out", str(out_file))
    assert code == 0 and "wrote the mapping to" in out
    assert out_file.exists()


# -- usage ----------------------------------------------------------------------


def test_cloudtrail_lookup_needs_boto3(monkeypatch: pytest.MonkeyPatch) -> None:
    from trustmesh.cli import usage

    monkeypatch.setitem(sys.modules, "boto3", None)
    with pytest.raises(typer.BadParameter, match="'aws' extra"):
        usage._boto_client("cloudtrail", None, None)


def test_cloudtrail_lookup_errors_are_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from trustmesh.cli import usage

    class Denied:
        def get_paginator(self, name: str) -> Any:
            raise RuntimeError("AccessDenied: not allowed")

    monkeypatch.setattr(usage, "_boto_client", lambda *a: Denied())
    code, out = _cli(
        "ingest", "cloudtrail", "--lookup", "--out", str(tmp_path / "usage.json")
    )
    assert code == 2 and "could not read CloudTrail" in out


# -- render ----------------------------------------------------------------------


def test_spin_stops_cleanly_on_ctrl_c(monkeypatch: pytest.MonkeyPatch) -> None:
    from trustmesh.cli import render

    def interrupted(*args: Any, **kwargs: Any) -> str:
        raise KeyboardInterrupt

    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    render._spin(
        SimpleNamespace(frame=interrupted), "ascii", "none", 20, 5, 30.0, None, True
    )  # type: ignore[arg-type]
    assert render.ALT_SCREEN_OFF in out.getvalue()


def test_render_says_when_nodes_were_collapsed(tmp_path: Path) -> None:
    from trustmesh.ingest.generator import generate_environment

    big = tmp_path / "big.json"
    big.write_text(generate_environment(60, seed=3).model_dump_json(), "utf-8")
    code, out = _cli(
        "graph",
        "render",
        str(big),
        "--no-cache",
        "--max-nodes",
        "10",
        "--cols",
        "60",
        "--rows",
        "16",
        "--renderer",
        "ascii",
    )
    assert code == 0, out
    assert "collapsed into groups" in out


# -- catalog, federation, iac, serve ------------------------------------------------


def test_catalog_show_truncates_long_listings() -> None:
    code, out = _cli("catalog", "show", "iam:*", "--limit", "2")
    assert code == 0 and "more (use --limit or --format json)" in out
    code, out = _cli("catalog", "show", "iam:PassRole", "--limit", "5")
    assert code == 0 and "more (use --limit" not in out


def test_federated_analysis_without_explain_or_out() -> None:
    code, out = _cli(
        "analyze", str(EKS / "aws.json"), "--federate", str(EKS / "k8s.json")
    )
    assert code == 0, out
    assert "cross a cloud or cluster boundary" in out and "wrote" not in out


def test_iac_plans_without_unknowns(tmp_path: Path) -> None:
    plan = {
        "format_version": "1.2",
        "planned_values": {"root_module": {"resources": []}},
        "resource_changes": [],
        "configuration": {"root_module": {}},
    }
    path = tmp_path / "plan.json"
    import json

    path.write_text(json.dumps(plan), "utf-8")
    code, out = _cli("iac", "terraform", str(path))
    assert code == 0, out
    assert "could not be resolved" not in out


def test_serve_without_the_console(monkeypatch: pytest.MonkeyPatch) -> None:
    import uvicorn

    ran: list[dict[str, Any]] = []
    monkeypatch.setattr(uvicorn, "run", lambda application, **kw: ran.append(kw))
    monkeypatch.setenv("TRUSTMESH_DATABASE_URL", "sqlite://")
    monkeypatch.delenv("TRUSTMESH_UI", raising=False)
    code, out = _cli("serve", "--dev")
    assert code == 0, out
    assert ran and "web console" not in out
