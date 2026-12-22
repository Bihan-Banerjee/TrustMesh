"""Compliance mapping data, assessment, and the export / compliance CLI and API."""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from trustmesh.compliance import (
    FRAMEWORKS,
    ComplianceError,
    _parse,
    assess,
    assess_all,
    control_index,
    load_framework,
)
from trustmesh.formats.export import report_from_files
from trustmesh.ingest.fixture import load_environment
from trustmesh.reach.techniques import TECHNIQUES
from trustmesh.reporting import build_report
from trustmesh.suppress import Suppression, Suppressions

ROOT = Path(__file__).resolve().parents[2]
STARTER = ROOT / "scenarios" / "starter-org" / "environment.json"
EKS = ROOT / "scenarios" / "eks-irsa-escalation"
ANSI = re.compile(r"\x1b\[[0-9;]*m")


@pytest.fixture(scope="module")
def report() -> dict[str, Any]:
    return build_report(load_environment(STARTER))


def test_framework_files_are_well_formed() -> None:
    known = {t.technique_id for t in TECHNIQUES}
    for framework_id in FRAMEWORKS:
        framework = load_framework(framework_id)
        assert framework.framework_id == framework_id
        assert framework.source.startswith("https://")
        assert "own" in framework.notice, "titles are paraphrases, never benchmark text"
        ids = [c.control_id for c in framework.controls]
        assert len(ids) == len(set(ids)), "control ids are unique"
        for control in framework.controls:
            assert 0 < len(control.title) <= 120
            unknown = set(control.match.get("techniques", ())) - known
            assert not unknown, f"{framework_id} {control.control_id}: {unknown}"
    with pytest.raises(ComplianceError, match="unknown framework"):
        load_framework("pci-dss")
    with pytest.raises(ComplianceError, match="malformed"):
        _parse({"framework": "x"})
    with pytest.raises(ComplianceError, match="unknown match rules"):
        _parse({"controls": [{"id": "1", "title": "t", "match": {"regex": "."}}]})


def test_starter_org_mapping(report: dict[str, Any]) -> None:
    cis = assess(report, "cis-aws-3.0")
    by_id = {c["id"]: c for c in cis["results"]}
    assert by_id["1.16"]["open"] == len(report["findings"])
    assert by_id["1.20"]["status"] == "findings", "the external account trust"
    assert by_id["1.15"]["status"] == "findings", "alice attaches a policy to herself"
    nist = {c["id"]: c for c in assess(report, "nist-800-53-r5")["results"]}
    assert nist["AC-6"]["open"] == len(report["findings"])
    assert nist["AC-20"]["status"] == "findings"
    assert nist["IA-9"]["status"] == "clear"
    assert {r["framework"] for r in report["compliance"]} == set(FRAMEWORKS)
    index = control_index(report)
    assert all("nist-800-53-r5:AC-6" in controls for controls in index.values())


def test_federated_scope_and_bridges() -> None:
    fed = report_from_files([EKS / "aws.json", EKS / "k8s.json"])
    cis = assess(fed, "cis-aws-3.0")
    nist = {c["id"]: c for c in assess(fed, "nist-800-53-r5")["results"]}
    assert cis["findings_in_scope"] < len(fed["findings"]), (
        "CIS AWS covers paths ending in AWS"
    )
    assert nist["IA-9"]["status"] == "findings", "IRSA and aws-auth bridges"
    k8s_only = report_from_files([EKS / "k8s.json"])
    assert assess(k8s_only, "cis-aws-3.0")["findings_in_scope"] == 0


def test_suppressed_findings_do_not_count_as_open(report: dict[str, Any]) -> None:
    env = load_environment(STARTER)
    rules = [
        Suppression("accepted", "sec", date(2099, 1, 1), finding_id=f["id"])
        for f in report["findings"]
    ]
    quiet = build_report(env, Suppressions(rules))
    results = assess_all(quiet)
    for result in results:
        assert result["controls_with_findings"] == 0
        assert any(c["suppressed"] for c in result["results"])


def _cli(*args: str, env: dict[str, str] | None = None) -> tuple[int, str]:
    from trustmesh.cli.main import app

    result = CliRunner().invoke(
        app, list(args), env={"COLUMNS": "200", "NO_COLOR": "1", **(env or {})}
    )
    return result.exit_code, ANSI.sub("", result.output)


def test_cli_compliance(tmp_path: Path) -> None:
    code, out = _cli("compliance", str(STARTER), "--framework", "cis-aws-3.0")
    assert code == 0 and "1.16" in out and "related findings" in out
    assert "cisecurity.org" in out
    target = tmp_path / "map.json"
    code, out = _cli(
        "compliance", str(STARTER), "--framework", "all", "--json", "--out", str(target)
    )
    assert code == 0
    assert {f["framework"] for f in json.loads(out)["frameworks"]} == set(FRAMEWORKS)
    assert json.loads(target.read_text(encoding="utf-8")) == json.loads(out)
    code, out = _cli("compliance", str(STARTER), "--framework", "soc2")
    assert code == 2 and "unknown framework" in out
    code, out = _cli("compliance", str(tmp_path / "nope.json"))
    assert code == 2 and "file not found" in out
    code, out = _cli("compliance", str(EKS / "aws.json"), str(EKS / "k8s.json"))
    assert code == 0 and "IA-9" in out


def test_cli_export_formats(tmp_path: Path) -> None:
    code, out = _cli("export", str(STARTER), "--format", "csv")
    assert code == 0 and out.startswith("id,fingerprint,severity")
    target = tmp_path / "report.html"
    code, out = _cli("export", str(STARTER), "-f", "html", "-o", str(target))
    assert code == 0 and "wrote 6 finding(s) as html" in out
    assert target.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    code, out = _cli("export", str(STARTER), "-f", "asff", "--account-id", "111122223333")
    assert code == 0 and json.loads(out)[0]["SchemaVersion"] == "2018-10-08"
    code, out = _cli("export", str(STARTER), "-f", "junit", "--fail-on", "critical")
    assert code == 0 and "<testsuites" in out
    code, out = _cli("export", str(STARTER), "-f", "pdf")
    assert code == 2 and "unknown format" in out
    code, out = _cli("export", str(STARTER), "-f", "asff")
    assert code == 2 and "account id" in out
    code, out = _cli("export", str(STARTER), "-f", "csv", "--push")
    assert code == 2 and "--push works with" in out


def test_cli_export_push_asff(monkeypatch: pytest.MonkeyPatch) -> None:
    boto3 = pytest.importorskip("boto3")
    moto = pytest.importorskip("moto")
    creds = dict.fromkeys(
        ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"), "testing"
    )
    for key, value in creds.items():
        monkeypatch.setenv(key, value)
    with moto.mock_aws():
        boto3.client("securityhub", region_name="us-east-1").enable_security_hub()
        code, out = _cli(
            "export",
            str(STARTER),
            "-f",
            "asff",
            "--push",
            "--account-id",
            "111122223333",
            env=creds,
        )
        assert code == 0 and "imported 6 finding(s) into Security Hub" in out
        findings = boto3.client("securityhub", region_name="us-east-1").get_findings()[
            "Findings"
        ]
        assert len(findings) == 6
    code, out = _cli("export", str(STARTER), "-f", "asff", "--push")
    assert code == 2 and "--account-id" in out
    code, out = _cli(
        "export", str(STARTER), "-f", "asff", "--push", "--account-id", "123"
    )
    assert code == 2 and "12-digit" in out


def test_cli_export_push_splunk(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[httpx.Request] = []
    real = httpx.Client
    status = {"code": 200}

    def factory(**kwargs: Any) -> httpx.Client:
        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            return httpx.Response(status["code"])

        return real(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(httpx, "Client", factory)
    token = {"TRUSTMESH_SPLUNK_HEC_TOKEN": "hec-token"}
    code, out = _cli(
        "export",
        str(STARTER),
        "-f",
        "splunk",
        "--push",
        "--hec-url",
        "https://splunk.example:8088",
        "--hec-index",
        "sec",
        env=token,
    )
    assert code == 0 and "sent 6 event(s)" in out
    assert seen[0].headers["authorization"] == "Splunk hec-token"
    assert json.loads(seen[0].content.splitlines()[0])["index"] == "sec"
    status["code"] = 401
    code, out = _cli(
        "export",
        str(STARTER),
        "-f",
        "splunk",
        "--push",
        "--hec-url",
        "https://splunk.example",
        env=token,
    )
    assert code == 1 and "HTTP 401" in out
    code, out = _cli("export", str(STARTER), "-f", "splunk", "--push", env=token)
    assert code == 2 and "--hec-url" in out
    monkeypatch.delenv("TRUSTMESH_SPLUNK_HEC_TOKEN", raising=False)
    code, out = _cli(
        "export", str(STARTER), "-f", "splunk", "--push", "--hec-url", "https://s.example"
    )
    assert code == 2 and "TRUSTMESH_SPLUNK_HEC_TOKEN" in out


@pytest.fixture
def client(tmp_path: Path) -> TestClient:
    from trustmesh.api import create_app
    from trustmesh.store import Database

    db = Database(url=f"sqlite:///{tmp_path / 'api.db'}")
    api = TestClient(create_app(db=db, synchronous=True))
    env = json.loads(STARTER.read_text(encoding="utf-8"))
    assert api.post("/environments", json=env).status_code == 200
    return api


def test_api_compliance(client: TestClient) -> None:
    result = client.get("/environments/starter-org/compliance").json()
    assert (
        result["framework"] == "nist-800-53-r5" and result["controls_with_findings"] > 0
    )
    cis = client.get(
        "/environments/starter-org/compliance", params={"framework": "cis-aws-3.0"}
    )
    assert cis.json()["framework"] == "cis-aws-3.0"
    both = client.get(
        "/environments/starter-org/compliance", params={"framework": "all"}
    ).json()
    assert len(both["frameworks"]) == len(FRAMEWORKS)
    assert (
        client.get(
            "/environments/starter-org/compliance", params={"framework": "x"}
        ).status_code
        == 422
    )
    assert client.get("/environments/nope/compliance").status_code == 404
    assert "compliance" in client.get("/environments/starter-org/report").json()


def test_api_export(client: TestClient) -> None:
    response = client.get("/environments/starter-org/export", params={"format": "csv"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert (
        response.headers["content-disposition"]
        == 'attachment; filename="trustmesh-starter-org.csv"'
    )
    assert response.text.startswith("id,fingerprint")
    ocsf = client.get(
        "/environments/starter-org/export", params={"format": "ocsf"}
    ).json()
    assert ocsf[0]["class_uid"] == 2004
    asff = client.get(
        "/environments/starter-org/export",
        params={"format": "asff", "account_id": "111122223333"},
    )
    assert asff.status_code == 200
    assert (
        client.get(
            "/environments/starter-org/export", params={"format": "asff"}
        ).status_code
        == 422
    )
    assert (
        client.get(
            "/environments/starter-org/export", params={"format": "pdf"}
        ).status_code
        == 422
    )
    assert (
        client.get("/environments/nope/export", params={"format": "csv"}).status_code
        == 404
    )
