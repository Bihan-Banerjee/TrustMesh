"""Usage in remediation, the report bundle, and the CLI."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.usage import trail
from trustmesh.cli.main import app
from trustmesh.ingest.fixture import load_environment
from trustmesh.remediate import build_plan
from trustmesh.reporting import build_report
from trustmesh.usage import build_index

STARTER = str(
    Path(__file__).resolve().parents[2] / "scenarios" / "starter-org" / "environment.json"
)


_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]|\x1b\]8;[^\x1b]*\x1b\\")


def _invoke(*args: str) -> tuple[int, str]:
    result = CliRunner().invoke(app, list(args), env={"COLUMNS": "200"})
    # Rich styles output on CI (GITHUB_ACTIONS); compare the plain text.
    return result.exit_code, _ANSI.sub("", result.output)


@pytest.fixture
def usage_file(tmp_path: Path) -> Path:
    log = tmp_path / "trail.json"
    log.write_text(json.dumps(trail.document()), encoding="utf-8")
    out = tmp_path / "usage.json"
    code, output = _invoke(
        "ingest", "cloudtrail", "-f", str(log), "--env", STARTER, "-o", str(out)
    )
    assert code == 0, output
    return out


def test_plan_removes_unused_grants_first() -> None:
    env = load_environment(Path(STARTER))
    plain = build_plan(env)
    used = build_plan(env, usage=build_index(trail.records(), env=env))
    assert used.final_paths == plain.final_paths == 0
    rationales = [step.rationale for step in used.steps]
    unused = [
        i for i, r in enumerate(rationales) if "not used in the observed window" in r
    ]
    checked = [i for i, r in enumerate(rationales) if "Check before removing" in r]
    assert unused
    assert checked
    assert max(unused) < min(checked)
    assert all("observed window" not in step.rationale for step in plain.steps)


def test_rationale_keeps_sid_case() -> None:
    plan = build_plan(load_environment(Path(STARTER)))
    assert any("Sid AllowCiAssume" in step.rationale for step in plan.steps)
    assert all(step.rationale[0].isupper() for step in plan.steps)


def test_report_annotates_edges_and_findings() -> None:
    env = load_environment(Path(STARTER))
    plain = build_report(env)
    report = build_report(env, usage=build_index(trail.records(), env=env))
    assert "usage" not in plain
    assert all("usage" not in f for f in plain["findings"])
    assert report["usage"]["events"] == 5
    statuses = {e["attributes"].get("usage") for e in report["graph"]["edges"]}
    assert {"exercised", "unused"} <= statuses
    exercised = [f for f in report["findings"] if f["usage"]["exercised"]]
    assert exercised
    assert all(f["usage"]["static_score"] <= f["risk_score"] for f in report["findings"])


def test_ingest_cloudtrail_summary(usage_file: Path) -> None:
    data = json.loads(usage_file.read_text(encoding="utf-8"))
    assert data["format"] == "trustmesh-usage"
    assert len(data["events"]) == 5


def test_ingest_cloudtrail_with_access_advisor(tmp_path: Path) -> None:
    advisor = tmp_path / "advisor.json"
    advisor.write_text(
        json.dumps(
            {
                "principals": [
                    {
                        "id": trail.ALICE,
                        "services": [
                            {
                                "service": "iam",
                                "last_authenticated": "2026-12-01T00:00:00Z",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "usage.json"
    code, output = _invoke(
        "ingest", "cloudtrail", "--access-advisor", str(advisor), "-o", str(out)
    )
    assert code == 0, output
    assert "no events" in output
    assert json.loads(out.read_text(encoding="utf-8"))["services"]


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ((), "give --file, --s3, --lookup or --access-advisor"),
        (("-f", "missing-trail.json"), "not found"),
    ],
)
def test_ingest_cloudtrail_errors(args: tuple[str, ...], message: str) -> None:
    code, output = _invoke("ingest", "cloudtrail", *args)
    assert code == 2
    assert message in output


def test_ingest_cloudtrail_bad_json(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    code, output = _invoke(
        "ingest", "cloudtrail", "-f", str(bad), "-o", str(tmp_path / "u.json")
    )
    assert code == 2
    assert "could not read CloudTrail" in output


def test_ingest_cloudtrail_bad_access_advisor(tmp_path: Path) -> None:
    bad = tmp_path / "advisor.json"
    bad.write_text("{", encoding="utf-8")
    code, output = _invoke("ingest", "cloudtrail", "--access-advisor", str(bad))
    assert code == 2
    assert "could not read" in output


def test_ingest_cloudtrail_s3_and_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.usage.test_cloudtrail import _CloudTrail

    boto3 = pytest.importorskip("boto3")
    moto = pytest.importorskip("moto")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    lookup_client = _CloudTrail(
        [{"Events": [{"CloudTrailEvent": json.dumps(r)} for r in trail.records()]}]
    )
    import trustmesh.cli.usage as usage_cli

    real = usage_cli._boto_client

    def fake_client(service: str, profile: str | None, region: str | None) -> object:
        return (
            lookup_client if service == "cloudtrail" else real(service, profile, region)
        )

    monkeypatch.setattr(usage_cli, "_boto_client", fake_client)
    with moto.mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="trail")
        s3.put_object(
            Bucket="trail", Key="logs/a.json", Body=json.dumps(trail.document())
        )
        out = tmp_path / "usage.json"
        code, output = _invoke(
            "ingest",
            "cloudtrail",
            "--s3",
            "s3://trail/logs/",
            "--lookup",
            "--days",
            "7",
            "--region",
            "us-east-1",
            "-o",
            str(out),
        )
    assert code == 0, output
    data = json.loads(out.read_text(encoding="utf-8"))
    assert len(data["events"]) == 10
    assert data["sources"] == ["s3://trail/logs/", "lookup:7d"]


def test_ingest_cloudtrail_s3_errors_are_clean() -> None:
    code, output = _invoke("ingest", "cloudtrail", "--s3", "https://not-s3")
    assert code == 2
    assert "could not read CloudTrail" in output


def test_analyze_with_usage(usage_file: Path, tmp_path: Path) -> None:
    out = tmp_path / "findings.json"
    code, output = _invoke("analyze", STARTER, "--usage", str(usage_file), "-o", str(out))
    assert code == 0, output
    assert "exercised" in output
    assert "2 path(s) exercised end to end" in output
    findings = json.loads(out.read_text(encoding="utf-8"))["findings"]
    assert all("usage" in f for f in findings)


def test_check_and_remediate_with_usage(usage_file: Path) -> None:
    code, output = _invoke(
        "check", STARTER, "--fail-on", "none", "--usage", str(usage_file)
    )
    assert code == 0, output
    code, output = _invoke("remediate", STARTER, "--usage", str(usage_file))
    assert code == 0, output
    assert "not used in the observed window" in output


@pytest.mark.parametrize("content", [None, "{}", "[1]"])
def test_bad_usage_file(tmp_path: Path, content: str | None) -> None:
    path = tmp_path / "usage.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    code, output = _invoke("analyze", STARTER, "--usage", str(path))
    assert code == 2
    assert "usage file" in output
