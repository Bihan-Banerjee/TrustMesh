"""``remediate --open-pr``, ``github comment`` and ``--summary``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from tests.github.fake import FakeGitHub
from trustmesh.cli.main import app
from trustmesh.github import MARKER

STARTER = "scenarios/starter-org/environment.json"


def _invoke(*args: str, env: dict[str, str] | None = None) -> tuple[int, str]:
    result = CliRunner().invoke(app, list(args), env={"COLUMNS": "200", **(env or {})})
    return result.exit_code, result.output


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeGitHub:
    """Route the CLI's GitHub client to the in-memory API."""

    import trustmesh.github.client as client_module

    fake = FakeGitHub()
    original = client_module.GitHubClient.__post_init__

    def post_init(self: Any) -> None:
        self.transport = fake.transport()
        original(self)

    monkeypatch.setattr(client_module.GitHubClient, "__post_init__", post_init)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.setenv("GITHUB_TOKEN", "test-token-not-real")
    return fake


def test_remediate_open_pr(fake: FakeGitHub) -> None:
    code, output = _invoke("remediate", STARTER, "--open-pr", "--repo", "acme/infra")
    assert code == 0, output
    assert "Pull request created: https://github.com/acme/infra/pull/7" in output
    pr = next(
        b for m, p, b in fake.calls if (m, p) == ("POST", "/repos/acme/infra/pulls")
    )
    assert pr["head"] == "trustmesh/remediate-starter-org" and pr["base"] == "main"
    assert pr["title"] == "TrustMesh: remediate 6 escalation path(s) in starter-org"
    assert "test-token-not-real" not in output


def test_remediate_dry_run_and_errors(
    fake: FakeGitHub, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    code, output = _invoke(
        "remediate",
        STARTER,
        "--open-pr",
        "--repo",
        "acme/infra",
        "--dry-run",
        "--branch",
        "tm/x",
        "--base",
        "main",
    )
    assert (
        code == 0
        and "Dry run: would commit 2 file(s) to tm/x" in output
        and fake.writes() == []
    )
    assert _invoke("remediate", STARTER, "--open-pr")[0] == 2
    assert _invoke("remediate", STARTER, "--repo", "acme/infra")[0] == 2
    bad = tmp_path / "map.json"
    bad.write_text("{nope", "utf-8")
    assert (
        _invoke(
            "remediate",
            STARTER,
            "--open-pr",
            "--repo",
            "acme/infra",
            "--policy-map",
            str(bad),
        )[0]
        == 2
    )
    monkeypatch.delenv("GITHUB_TOKEN")
    code, output = _invoke("remediate", STARTER, "--open-pr", "--repo", "acme/infra")
    assert code == 2 and "GITHUB_TOKEN" in output


def test_remediate_with_policy_map(
    fake: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = Path.cwd()
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowCiAssume",
                "Effect": "Allow",
                "Principal": {"AWS": "x"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    (tmp_path / "trust.json").write_text(json.dumps(trust, indent=2), "utf-8")
    (tmp_path / "map.json").write_text(
        json.dumps({"arn:aws:iam::111122223333:role/admin::trust": "trust.json"}), "utf-8"
    )
    monkeypatch.chdir(tmp_path)
    code, output = _invoke(
        "remediate",
        str(root / STARTER),
        "--open-pr",
        "--repo",
        "acme/infra",
        "--policy-map",
        "map.json",
    )
    assert code == 0, output
    assert "patched in place: trust.json" in output
    blobs = [b["content"] for m, p, b in fake.calls if p.endswith("/git/blobs")]
    assert any('"Statement": []' in b for b in blobs)


def test_nothing_to_remediate(fake: FakeGitHub, tmp_path: Path) -> None:
    empty = tmp_path / "env.json"
    empty.write_text(json.dumps({"environment_id": "empty"}), "utf-8")
    code, output = _invoke("remediate", str(empty), "--open-pr", "--repo", "acme/infra")
    assert code == 0 and "Nothing to remediate" in output and fake.calls == []


def test_github_comment(fake: FakeGitHub, tmp_path: Path) -> None:
    body = tmp_path / "summary.md"
    body.write_text("hello", "utf-8")
    code, output = _invoke(
        "github", "comment", str(body), "--repo", "acme/infra", "--pr", "4"
    )
    assert code == 0 and "comment created on acme/infra#4" in output
    code, output = _invoke(
        "github", "comment", str(body), "--repo", "acme/infra", "--pr", "4", "--dry-run"
    )
    assert code == 0 and "would call POST /repos/acme/infra/issues/4/comments" in output
    assert (
        _invoke(
            "github",
            "comment",
            str(tmp_path / "missing.md"),
            "--repo",
            "acme/infra",
            "--pr",
            "4",
        )[0]
        == 2
    )


def test_check_and_iac_summary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    summary = tmp_path / "s.md"
    code, _ = _invoke("check", STARTER, "--summary", str(summary), "--no-suppressions")
    text = summary.read_text("utf-8")
    assert code == 1 and text.startswith(MARKER)
    assert "## TrustMesh policy gate FAILED: findings at or above critical" in text
    assert "| critical | high | medium | low | suppressed |" in text
    code, _ = _invoke(
        "check",
        STARTER,
        "--summary",
        str(summary),
        "--baseline",
        STARTER,
        "--fail-on",
        "none",
        "--no-suppressions",
    )
    text = summary.read_text("utf-8")
    assert (
        code == 0 and "policy gate passed" in text and "**0** new since baseline" in text
    )

    from tests.iac.test_cli import TF

    monkeypatch.chdir(TF)
    policy_map = tmp_path / "map.json"
    code, output = _invoke(
        "iac",
        "terraform",
        "plan.json",
        "--summary",
        str(summary),
        "--policy-map",
        str(policy_map),
        "--no-suppressions",
    )
    assert code == 1, output
    text = summary.read_text("utf-8")
    assert "`dev` -> `deployer`" in text and "`main.tf:15`" in text
    assert json.loads(policy_map.read_text("utf-8")) == {
        "arn:aws:iam::111122223333:policy/ci-passrole": "policies/passrole.json"
    }


def test_summary_truncates_and_handles_empty() -> None:
    from trustmesh.github.summary import gate_summary
    from trustmesh.ingest.fixture import load_environment
    from trustmesh.risk import score_environment

    _, scored = score_environment(load_environment(Path(STARTER)))
    text = gate_summary("e", scored * 10, fail_on="none", failed=False)
    assert "more not shown" in text
    assert "No escalation paths found." in gate_summary(
        "e", [], fail_on="none", failed=False
    )


def test_without_httpx(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import builtins
    import sys

    real_import = builtins.__import__

    def no_httpx(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "httpx" or name.startswith("httpx."):
            raise ModuleNotFoundError("No module named 'httpx'")
        return real_import(name, *args, **kwargs)

    for name in [
        m
        for m in sys.modules
        if m == "httpx" or m.startswith(("httpx.", "trustmesh.github"))
    ]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setattr(builtins, "__import__", no_httpx)
    summary = tmp_path / "s.md"
    code, _ = _invoke(
        "check",
        STARTER,
        "--summary",
        str(summary),
        "--fail-on",
        "none",
        "--no-suppressions",
    )
    assert code == 0 and summary.read_text("utf-8").startswith(MARKER)
    code, output = _invoke(
        "github", "comment", str(summary), "--repo", "acme/infra", "--pr", "1"
    )
    assert code == 2 and "trustmesh[github]" in output
    code, output = _invoke("remediate", STARTER, "--open-pr", "--repo", "acme/infra")
    assert code == 2 and "trustmesh[github]" in output


def test_lazy_exports() -> None:
    import trustmesh.github as gh

    assert gh.MARKER == MARKER and "gate_summary" in gh.__all__
    with pytest.raises(AttributeError):
        _ = gh.nothing_here
