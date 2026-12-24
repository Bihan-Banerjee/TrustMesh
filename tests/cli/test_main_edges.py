"""Error paths and less-used options of the top-level CLI commands."""

from __future__ import annotations

import json
import re
import runpy
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from trustmesh.cli.main import app
from trustmesh.ingest.fixture import dump_environment, load_environment
from trustmesh.ir.models import Environment

STARTER = "scenarios/starter-org/environment.json"
AZURE = "scenarios/azure-rbac/export.json"
GCP = "scenarios/gcp-iam/export.json"


def _invoke(*args: str) -> tuple[int, str]:
    result = CliRunner().invoke(app, list(args), env={"COLUMNS": "200"})
    plain = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    return result.exit_code, " ".join(plain.replace("│", " ").split())


def _env_file(tmp_path: Path, env: Environment, name: str = "env.json") -> str:
    path = tmp_path / name
    dump_environment(env, path)
    return str(path)


def _empty(tmp_path: Path) -> str:
    return _env_file(tmp_path, Environment(environment_id="empty"), "empty.json")


def test_version_names_the_matcher_backend() -> None:
    code, output = _invoke("version")
    assert code == 0
    assert "matcher backend:" in output


def test_an_invalid_environment_is_a_clean_error(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"environment_id": 1, "identities": "x"}), "utf-8")
    code, output = _invoke("analyze", str(bad))
    assert code == 2
    assert "schema error(s)" in output and "scenarios emit" in output


def test_an_unreadable_environment_is_a_clean_error(tmp_path: Path) -> None:
    code, output = _invoke("analyze", str(tmp_path))
    assert code == 2
    assert "could not read" in output


def test_explain_with_no_findings(tmp_path: Path) -> None:
    code, output = _invoke("explain", _empty(tmp_path))
    assert code == 0
    assert "No escalation findings" in output


def test_explain_rejects_an_ambiguous_prefix() -> None:
    code, output = _invoke("explain", STARTER, "")
    assert code == 2
    assert "ambiguous" in output


def test_why_rejects_an_ambiguous_name(tmp_path: Path) -> None:
    env = load_environment(Path(STARTER))
    first = env.identities[0]
    twin = first.model_copy(update={"identity_id": first.identity_id + "-twin"})
    env = env.model_copy(update={"identities": [*env.identities, twin]})
    code, output = _invoke("why", _env_file(tmp_path, env), first.name, "s3:GetObject")
    assert code == 2
    assert "ambiguous" in output


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (None, "file not found"),
        ("{nope", "could not read"),
        ("[1, 2]", "must contain a JSON object"),
    ],
)
def test_validate_reports_bad_input_files(
    tmp_path: Path, content: str | None, message: str
) -> None:
    path = tmp_path / "analyzer.json"
    if content is not None:
        path.write_text(content, "utf-8")
    code, output = _invoke("validate", STARTER, "--access-analyzer", str(path))
    assert code == 2
    assert message in output


def test_validate_against_access_analyzer_only(tmp_path: Path) -> None:
    env = load_environment(Path(STARTER))
    resource = env.resources[0].arn if env.resources else "arn:aws:s3:::x"
    path = tmp_path / "analyzer.json"
    path.write_text(
        json.dumps(
            {
                "findings": [
                    {"resource": "arn:aws:s3:::only-analyzer", "status": "ACTIVE"},
                    {"resource": resource, "status": "ARCHIVED"},
                ]
            }
        ),
        "utf-8",
    )
    code, output = _invoke("validate", STARTER, "--access-analyzer", str(path))
    assert code == 0, output
    assert "analyzer only (possible coverage gap): arn:aws:s3:::only-analyzer" in output


def test_cloud_scans_write_reports_and_validate_the_gate(tmp_path: Path) -> None:
    out = tmp_path / "azure.json"
    code, output = _invoke("azure", AZURE, "--out", str(out))
    assert code == 0, output
    assert json.loads(out.read_text("utf-8"))["environment_id"]
    code, output = _invoke("azure", AZURE, "--fail-on", "bogus")
    assert code == 2 and "--fail-on must be" in output
    # A gate whose threshold no finding reaches passes.
    quiet = tmp_path / "gcp.json"
    quiet.write_text(
        json.dumps(
            {
                "project_id": "p1",
                "bindings": [{"role": "roles/viewer", "members": ["user:a@example.com"]}],
            }
        ),
        "utf-8",
    )
    code, output = _invoke("gcp", str(quiet), "--fail-on", "low")
    assert code == 0, output
    assert "0 GCP escalation findings" in output


def test_monitor_webhook_and_fail_on_new(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import trustmesh.monitor as monitor

    sent: list[Any] = []
    monkeypatch.setattr(monitor.WebhookNotifier, "notify", lambda self, a: sent.append(a))
    base = _empty(tmp_path)
    args = ["monitor", STARTER, "--against", base, "--no-suppressions"]
    code, output = _invoke(*args, "--webhook", "https://hooks.example.invalid/x")
    assert code == 0, output
    assert "alert delivered to webhook" in output and len(sent) == 1

    def fail(self: Any, alert: Any) -> None:
        raise OSError("connection refused")

    monkeypatch.setattr(monitor.WebhookNotifier, "notify", fail)
    code, output = _invoke(
        *args, "--webhook", "https://hooks.example.invalid/x", "--fail-on-new"
    )
    assert code == 1
    assert "webhook delivery failed: connection refused" in output


def test_report_writes_a_file(tmp_path: Path) -> None:
    out = tmp_path / "report.md"
    code, output = _invoke("report", STARTER, "--out", str(out))
    assert code == 0, output
    assert out.read_text("utf-8").startswith("#")


def test_serve_reports_invalid_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTMESH_DATABASE_URL", "sqlite://")
    monkeypatch.setenv("TRUSTMESH_RATE_LIMIT", "lots")
    code, output = _invoke("serve", "--dev")
    assert code == 1
    assert "invalid TRUSTMESH_* configuration" in output


def test_serve_runs_uvicorn(monkeypatch: pytest.MonkeyPatch) -> None:
    import uvicorn

    calls: list[dict[str, Any]] = []
    monkeypatch.setenv("TRUSTMESH_DATABASE_URL", "sqlite://")
    monkeypatch.setenv("TRUSTMESH_UI", "true")
    monkeypatch.setattr(uvicorn, "run", lambda application, **kw: calls.append(kw))
    import trustmesh.api.app as api_app

    real = api_app.create_app
    monkeypatch.setattr(
        "trustmesh.api.create_app", lambda dev, ui: real(dev=dev, ui=False)
    )
    code, output = _invoke("serve", "--dev", "--port", "8123")
    assert code == 0, output
    assert "web console: http://127.0.0.1:8123/ui/" in output
    assert calls == [{"host": "127.0.0.1", "port": 8123}]


def test_remediate_writes_pr_artifacts(tmp_path: Path) -> None:
    code, output = _invoke("remediate", STARTER, "--pr", str(tmp_path / "pr"))
    assert code == 0, output
    assert sorted(p.name for p in (tmp_path / "pr").iterdir())


def test_remediate_lists_edits_it_could_not_apply_in_place(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import trustmesh.github.client as client_module
    from tests.github.fake import FakeGitHub

    fake = FakeGitHub()
    original = client_module.GitHubClient.__post_init__

    def post_init(self: Any) -> None:
        self.transport = fake.transport()
        original(self)

    monkeypatch.setattr(client_module.GitHubClient, "__post_init__", post_init)
    monkeypatch.setenv("GITHUB_TOKEN", "test-token-not-real")
    starter = str(Path(STARTER).resolve())
    monkeypatch.chdir(tmp_path)
    mapping = tmp_path / "map.json"
    mapping.write_text(
        json.dumps({"arn:aws:iam::111122223333:role/admin::trust": "missing.json"}),
        "utf-8",
    )
    code, output = _invoke(
        "remediate",
        starter,
        "--open-pr",
        "--repo",
        "acme/infra",
        "--policy-map",
        str(mapping),
        "--dry-run",
    )
    assert code == 0, output
    assert "not applied in place:" in output


def test_graph_build_without_out() -> None:
    code, output = _invoke("graph", "build", STARTER)
    assert code == 0
    assert "nodes" in output


def test_live_aws_ingest_errors_and_quiet_run(monkeypatch: pytest.MonkeyPatch) -> None:
    import trustmesh.ingest.live_aws as live_aws

    def broken(**_: Any) -> Environment:
        raise RuntimeError("ExpiredToken")

    monkeypatch.setattr(live_aws, "ingest_live_aws", broken)
    code, output = _invoke("ingest", "aws")
    assert code == 2 and "could not read the AWS account: ExpiredToken" in output

    starter = load_environment(Path(STARTER))
    monkeypatch.setattr(live_aws, "ingest_live_aws", lambda **_: starter)
    code, output = _invoke("ingest", "aws")
    assert code == 0 and "Ingested" in output and "wrote" not in output

    monkeypatch.setitem(sys.modules, "trustmesh.ingest.live_aws", None)
    code, output = _invoke("ingest", "aws")
    assert code == 2 and "trustmesh[aws]" in output


def test_live_aws_org_ingest_error(monkeypatch: pytest.MonkeyPatch) -> None:
    import trustmesh.ingest.live_aws_org as live_org

    def broken(**_: Any) -> Any:
        raise RuntimeError("AccessDenied")

    monkeypatch.setattr(live_org, "ingest_aws_org", broken)
    code, output = _invoke("ingest", "aws-org", "--role-name", "Scanner")
    assert code == 2
    assert "could not read the AWS Organization: AccessDenied" in output


@pytest.mark.parametrize(
    ("cloud", "module", "function", "flag", "value", "noun"),
    [
        (
            "azure",
            "live_azure",
            "ingest_azure_live",
            "--subscription",
            "sub-1",
            "subscription",
        ),
        ("gcp", "live_gcp", "ingest_gcp_live", "--project", "proj-1", "project"),
    ],
)
def test_live_cloud_ingest_errors_and_quiet_run(
    monkeypatch: pytest.MonkeyPatch,
    cloud: str,
    module: str,
    function: str,
    flag: str,
    value: str,
    noun: str,
) -> None:
    import importlib

    mod = importlib.import_module(f"trustmesh.ingest.{module}")

    def broken(_: str) -> dict[str, Any]:
        raise RuntimeError("denied")

    monkeypatch.setattr(mod, function, broken)
    code, output = _invoke("ingest", cloud, flag, value)
    assert code == 2 and f"could not read the {noun}: denied" in output

    monkeypatch.setattr(mod, function, lambda _: {"bindings": []})
    code, output = _invoke("ingest", cloud, flag, value)
    assert code == 0 and "Ingested a live" in output

    monkeypatch.setitem(sys.modules, f"trustmesh.ingest.{module}", None)
    code, output = _invoke("ingest", cloud, flag, value)
    assert code == 2


def test_live_k8s_ingest_without_analysis(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import trustmesh.ingest.live_k8s as live_k8s

    kubeconfig = tmp_path / "kubeconfig"
    kubeconfig.write_text("apiVersion: v1\n", "utf-8")
    monkeypatch.setattr(live_k8s, "ingest_k8s_live", lambda *a, **k: {"roles": []})
    code, output = _invoke(
        "ingest", "k8s", "--kubeconfig", str(kubeconfig), "--context", "throwaway"
    )
    assert code == 0, output
    assert "Ingested a live Kubernetes export." in output


def test_scenarios_list_and_emit(tmp_path: Path) -> None:
    code, output = _invoke("scenarios", "list")
    assert code == 0 and "starter-org" in output
    code, output = _invoke("scenarios", "emit", "--out-dir", str(tmp_path))
    assert code == 0
    assert (tmp_path / "starter-org" / "environment.json").is_file()
    code, output = _invoke("scenarios", "emit", "-o", str(tmp_path), "-n", "nope")
    assert code == 2 and "unknown scenario: nope" in output


def test_module_runs_as_a_script(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["trustmesh", "version"])
    with pytest.raises(SystemExit) as exit_info:
        runpy.run_module("trustmesh.cli.main", run_name="__main__")
    assert exit_info.value.code == 0


def test_run_gate_prints_locations_only_where_known(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from trustmesh.cli.main import run_gate

    env = load_environment(Path(STARTER))
    known: dict[str, tuple[str, int]] = {}

    def locations(item: Any) -> tuple[str, int] | None:
        fingerprint = item.path.fingerprint()
        if not known:
            known[fingerprint] = ("main.tf", 3)
        return known.get(fingerprint)

    run_gate(
        env,
        base_env=None,
        base_label="",
        fail_on="none",
        sarif=None,
        suppressions=None,
        locations=locations,
    )
    output = capsys.readouterr().out
    assert output.count("main.tf:3") == 1
