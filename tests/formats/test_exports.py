"""Export formats: structure per specification, escaping, delivery, and rendering."""

from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from trustmesh.formats.asff import AsffError, push_asff, to_asff
from trustmesh.formats.export import FORMATS, render, report_from_files, report_to_sarif
from trustmesh.formats.html import to_html
from trustmesh.formats.junit import to_junit
from trustmesh.formats.ocsf import to_ocsf
from trustmesh.formats.splunk import HecError, hec_events, push_hec
from trustmesh.formats.tabular import to_csv, to_markdown
from trustmesh.ingest.fixture import load_environment
from trustmesh.reporting import build_report
from trustmesh.suppress import Suppression, Suppressions

ROOT = Path(__file__).resolve().parents[2]
STARTER = ROOT / "scenarios" / "starter-org" / "environment.json"
EKS = ROOT / "scenarios" / "eks-irsa-escalation"
T0 = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
ACCOUNT = "111122223333"


@pytest.fixture(scope="module")
def report() -> dict[str, Any]:
    return build_report(load_environment(STARTER))


@pytest.fixture(scope="module")
def federated() -> dict[str, Any]:
    return report_from_files([EKS / "aws.json", EKS / "k8s.json"])


def _suppressed_report() -> dict[str, Any]:
    env = load_environment(STARTER)
    first = build_report(env)["findings"][0]
    rule = Suppression(
        "accepted risk", "sec-team", date(2099, 1, 1), finding_id=first["id"]
    )
    return build_report(env, Suppressions([rule]))


def _crafted(label: str, narrative: str, severity: str = "high") -> dict[str, Any]:
    return {
        "environment_id": "lab",
        "name": "lab",
        "graph": {
            "nodes": [
                {
                    "key": "a",
                    "attributes": {
                        "label": label,
                        "type": "user",
                        "account": "123456789012",
                    },
                },
                {
                    "key": "b",
                    "attributes": {
                        "label": "admin",
                        "type": "role",
                        "account": "123456789012",
                    },
                },
            ],
            "edges": [],
        },
        "findings": [
            {
                "id": "tm-0000000001",
                "fingerprint": "f" * 32,
                "risk_score": 80.0,
                "severity": severity,
                "confidence": 0.5,
                "source_id": "a",
                "target_id": "b",
                "kind": "reach-admin",
                "length": 1,
                "technique_ids": ["sts-assume-role"],
                "narrative": narrative,
            }
        ],
        "severity_counts": {severity: 1},
    }


# -- OCSF Detection Finding (class 2004) -----------------------------------------

OCSF_REQUIRED = {
    "activity_id": int,
    "category_uid": int,
    "class_uid": int,
    "finding_info": dict,
    "metadata": dict,
    "severity_id": int,
    "time": int,
    "type_uid": int,
}


def _check_ocsf(event: dict[str, Any]) -> None:
    for name, kind in OCSF_REQUIRED.items():
        assert isinstance(event.get(name), kind), name
    assert event["class_uid"] == 2004 and event["category_uid"] == 2
    assert event["type_uid"] == event["class_uid"] * 100 + event["activity_id"]
    assert event["activity_id"] in {0, 1, 2, 3, 99}
    assert event["severity_id"] in {0, 1, 2, 3, 4, 5, 6, 99}
    assert event["status_id"] in {0, 1, 2, 3, 4, 99}
    assert 0 <= event["risk_score"] <= 100 and 0 <= event["confidence_score"] <= 100
    info = event["finding_info"]
    assert isinstance(info["uid"], str) and info["uid"] and isinstance(info["title"], str)
    assert info["attacks"][0]["tactic"]["uid"] == "TA0004"
    meta = event["metadata"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", meta["version"])
    assert meta["product"]["name"] == "TrustMesh" and meta["product"]["vendor_name"]
    for resource in event["resources"]:
        assert isinstance(resource["uid"], str) and resource["uid"]


def test_ocsf_events_are_valid(report: dict[str, Any], federated: dict[str, Any]) -> None:
    events = to_ocsf(report, now=T0)
    assert len(events) == len(report["findings"])
    for event in [*events, *to_ocsf(federated, now=T0)]:
        _check_ocsf(event)
    first = events[0]
    assert first["time"] == int(T0.timestamp() * 1000)
    assert first["finding_info"]["uid"] == report["findings"][0]["fingerprint"]
    assert first["cloud"]["provider"] == "AWS"
    assert first["status"] == "New"
    assert first["unmapped"]["controls"], "mapped controls travel with the event"
    k8s = [
        e
        for e in to_ocsf(federated, now=T0)
        if e.get("cloud", {}).get("provider") == "Kubernetes"
    ]
    assert all(
        "cloud_partition" not in r
        for e in k8s
        for r in e["resources"]
        if r["uid"].startswith("k8s:")
    )


def test_ocsf_suppressed_status() -> None:
    events = to_ocsf(_suppressed_report(), now=T0)
    suppressed = [e for e in events if e["status_id"] == 3]
    assert len(suppressed) == 1
    assert suppressed[0]["status"] == "Suppressed"
    assert "accepted risk" in suppressed[0]["status_detail"]


# -- ASFF -------------------------------------------------------------------------

ASFF_REQUIRED = (
    "SchemaVersion",
    "Id",
    "ProductArn",
    "GeneratorId",
    "AwsAccountId",
    "Types",
    "CreatedAt",
    "UpdatedAt",
    "Severity",
    "Title",
    "Description",
    "Resources",
)
ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")


def _check_asff(record: dict[str, Any]) -> None:
    for name in ASFF_REQUIRED:
        assert name in record, name
    assert record["SchemaVersion"] == "2018-10-08"
    assert re.fullmatch(r"\d{12}", record["AwsAccountId"])
    assert ISO.match(record["CreatedAt"]) and ISO.match(record["UpdatedAt"])
    assert record["Severity"]["Label"] in {
        "INFORMATIONAL",
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    }
    assert 0 < len(record["Title"]) <= 256 and 0 < len(record["Description"]) <= 1024
    assert 1 <= len(record["Resources"]) <= 32
    for resource in record["Resources"]:
        assert resource["Type"] and resource["Id"] and len(resource["Id"]) <= 512
    assert all(re.fullmatch(r"[^/]+/[^/]+(/[^/]+)?", t) for t in record["Types"])
    assert len(record["ProductFields"]) <= 50
    assert all(isinstance(v, str) for v in record["ProductFields"].values())
    assert len(record.get("Compliance", {}).get("RelatedRequirements", [])) <= 32
    assert 0 <= record["Confidence"] <= 100
    assert record["Workflow"]["Status"] in {"NEW", "SUPPRESSED"}


def test_asff_records_are_valid(
    report: dict[str, Any], federated: dict[str, Any]
) -> None:
    records = to_asff(report, account_id=ACCOUNT, now=T0)
    for record in [*records, *to_asff(federated, account_id=ACCOUNT, now=T0)]:
        _check_asff(record)
    first = records[0]
    assert (
        first["ProductArn"]
        == f"arn:aws:securityhub:us-east-1:{ACCOUNT}:product/{ACCOUNT}/default"
    )
    assert first["Id"] == f"trustmesh/starter-org/{report['findings'][0]['fingerprint']}"
    assert first["CreatedAt"] == "2026-12-22T12:00:00.000Z"
    assert first["Resources"][0]["Type"] == "AwsIamRole"
    assert any(
        r.startswith("NIST.800-53.r5 ")
        for r in first["Compliance"]["RelatedRequirements"]
    )
    cross = to_asff(report, account_id="999999999999", region="eu-west-1", now=T0)
    assert cross[0]["AwsAccountId"] == ACCOUNT, "the target's own account wins"


def test_asff_limits_and_suppression() -> None:
    record = to_asff(_crafted("u", "x" * 5000), account_id=ACCOUNT, now=T0)[0]
    assert len(record["Description"]) == 1024 and record["Description"].endswith("...")
    suppressed = [
        r
        for r in to_asff(_suppressed_report(), account_id=ACCOUNT)
        if r["Workflow"]["Status"] == "SUPPRESSED"
    ]
    assert len(suppressed) == 1 and suppressed[0]["Note"]["UpdatedBy"] == "sec-team"
    with pytest.raises(AsffError, match="12-digit"):
        to_asff(_crafted("u", "n"), account_id="12345")


def test_push_asff_to_security_hub(
    report: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    boto3 = pytest.importorskip("boto3")
    moto = pytest.importorskip("moto")
    for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(key, "testing")
    with moto.mock_aws():
        client = boto3.client("securityhub", region_name="us-east-1")
        client.enable_security_hub()
        records = to_asff(report, account_id=ACCOUNT)
        result = push_asff(records, client)
        assert result == {"imported": len(records), "failed": []}
        assert len(client.get_findings()["Findings"]) == len(records)


def test_push_asff_batches_and_reports_failures() -> None:
    class Client:
        def __init__(self) -> None:
            self.sizes: list[int] = []

        def batch_import_findings(self, Findings: list[dict[str, Any]]) -> dict[str, Any]:
            self.sizes.append(len(Findings))
            return {
                "SuccessCount": len(Findings) - 1,
                "FailedCount": 1,
                "FailedFindings": [
                    {"Id": Findings[0]["Id"], "ErrorCode": "E", "ErrorMessage": "m"}
                ],
            }

    client = Client()
    result = push_asff([{"Id": str(i)} for i in range(250)], client)
    assert client.sizes == [100, 100, 50]
    assert result["imported"] == 247 and len(result["failed"]) == 3


# -- CSV, Markdown, HTML, JUnit -------------------------------------------------------


def test_csv(report: dict[str, Any]) -> None:
    parsed = list(csv.DictReader(io.StringIO(to_csv(report))))
    assert len(parsed) == len(report["findings"])
    assert parsed[0]["fingerprint"] == report["findings"][0]["fingerprint"]
    assert parsed[0]["suppressed"] == "no" and parsed[0]["controls"]
    injected = list(
        csv.DictReader(io.StringIO(to_csv(_crafted("=cmd|' /C calc'!A0", "+SUM(1)"))))
    )
    assert injected[0]["narrative"] == "'+SUM(1)"


def test_markdown(report: dict[str, Any]) -> None:
    text = to_markdown(report)
    assert text.startswith("# TrustMesh findings: ")
    assert f"`{report['findings'][0]['id']}`" in text
    crafted = to_markdown(_crafted("evil|user", "line\nbreak"))
    assert "evil\\|user" in crafted and "line break" in crafted
    empty = to_markdown({"environment_id": "e", "findings": [], "graph": {"nodes": []}})
    assert "No escalation paths found." in empty
    assert "Suppressed by sec-team" in to_markdown(_suppressed_report())


def test_html_is_self_contained_and_escaped(report: dict[str, Any]) -> None:
    page = to_html(report)
    assert page.startswith("<!DOCTYPE html>") and "Content-Security-Policy" in page
    assert "<script" not in page and "http-equiv" in page
    assert "NIST SP 800-53" in page and "CIS Amazon Web Services" in page
    evil = to_html(_crafted("<script>alert(1)</script>", "<img src=x onerror=alert(1)>"))
    assert "<script>" not in evil and "&lt;script&gt;" in evil
    assert "<img" not in evil
    assert "No escalation paths found." in to_html(
        {"environment_id": "e", "findings": []}
    )


def test_junit(report: dict[str, Any]) -> None:
    root = ET.fromstring(to_junit(_suppressed_report(), fail_on="high"))
    suite = root.find("testsuite")
    assert suite is not None
    assert suite.get("tests") == str(len(report["findings"]))
    assert suite.get("skipped") == "1"
    assert suite.get("failures") == str(len(report["findings"]) - 1)
    passing = ET.fromstring(
        to_junit(_crafted("u", "n", severity="medium"), fail_on="high")
    )
    assert passing.get("failures") == "0"
    failing = ET.fromstring(
        to_junit(_crafted("u", "n", severity="medium"), fail_on="low")
    )
    assert failing.get("failures") == "1"
    with pytest.raises(ValueError, match="fail_on"):
        to_junit(report, fail_on="urgent")


# -- Splunk HEC -------------------------------------------------------------------


def test_hec_events(report: dict[str, Any]) -> None:
    events = hec_events(report, index="security", host="scanner", now=T0)
    assert events[0]["sourcetype"] == "ocsf:detection_finding"
    assert events[0]["index"] == "security" and events[0]["host"] == "scanner"
    assert events[0]["time"] == T0.timestamp()
    _check_ocsf(events[0]["event"])


def test_push_hec_batches_with_the_token() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"text": "Success", "code": 0})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    events = [{"event": {"n": i}} for i in range(250)]
    assert (
        push_hec(events, url="https://splunk.example:8088/", token="tok", client=client)
        == 250
    )
    assert [len(r.content.splitlines()) for r in seen] == [100, 100, 50]
    assert str(seen[0].url) == "https://splunk.example:8088/services/collector/event"
    assert seen[0].headers["authorization"] == "Splunk tok"
    push_hec(
        events[:1],
        url="https://splunk.example/services/collector/event",
        token="t",
        client=client,
    )
    assert str(seen[-1].url) == "https://splunk.example/services/collector/event"


def test_push_hec_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    forbidden = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(403)))
    with pytest.raises(HecError, match="HTTP 403"):
        push_hec([{"event": 1}], url="https://s.example", token="t", client=forbidden)

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(HecError, match="ConnectError"):
        push_hec(
            [{"event": 1}],
            url="https://s.example",
            token="t",
            client=httpx.Client(transport=httpx.MockTransport(refuse)),
        )
    with pytest.raises(HecError, match="http"):
        push_hec([{"event": 1}], url="ftp://s.example", token="t")
    made: list[httpx.Client] = []
    real = httpx.Client

    def factory(**kwargs: Any) -> httpx.Client:
        client = real(
            transport=httpx.MockTransport(lambda r: httpx.Response(200)), **kwargs
        )
        made.append(client)
        return client

    monkeypatch.setattr(httpx, "Client", factory)
    assert push_hec([{"event": 1}], url="https://s.example", token="t") == 1
    assert made[0].is_closed


# -- rendering and inputs -------------------------------------------------------------


def test_every_format_renders(report: dict[str, Any], federated: dict[str, Any]) -> None:
    for fmt in FORMATS:
        for payload in (report, federated):
            assert render(payload, fmt, account_id=ACCOUNT).strip()
    with pytest.raises(ValueError, match="unknown format"):
        render(report, "pdf")
    with pytest.raises(AsffError, match="account id"):
        render(report, "asff")
    lines = render(report, "splunk").splitlines()
    assert all(json.loads(line)["event"]["class_uid"] == 2004 for line in lines)


def test_report_sarif(report: dict[str, Any]) -> None:
    log = report_to_sarif(_suppressed_report())
    results = log["runs"][0]["results"]
    assert log["version"] == "2.1.0" and len(results) == len(report["findings"])
    assert sum(1 for r in results if r.get("suppressions")) == 1
    assert results[0]["partialFingerprints"]["trustmesh/fingerprint/v1"]


def test_report_from_files(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="file not found"):
        report_from_files([tmp_path / "missing.json"])
    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        report_from_files([bad])
    k8s = report_from_files([EKS / "k8s.json"])
    assert k8s["cloud"] == "k8s" and "compliance" in k8s
    rule = Suppression("lab", "me", date(2099, 1, 1), match=(("kind", "*"),))
    fed = report_from_files(
        [EKS / "aws.json", EKS / "k8s.json"], suppressions=Suppressions([rule])
    )
    assert fed["findings"] and all(
        f["suppressed"]["owner"] == "me" for f in fed["findings"]
    )
    expired = Suppression("old", "me", date(2000, 1, 1), match=(("kind", "*"),))
    fresh = report_from_files(
        [EKS / "aws.json", EKS / "k8s.json"], suppressions=Suppressions([expired])
    )
    assert not any(f.get("suppressed") for f in fresh["findings"])
