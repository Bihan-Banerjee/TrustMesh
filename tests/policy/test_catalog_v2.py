"""The generated action catalog: building it, loading it, and what it is used for."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from trustmesh.cli.main import app
from trustmesh.ir.models import Condition
from trustmesh.policy import catalog as catalog_module
from trustmesh.policy import catalog_build
from trustmesh.policy.catalog import (
    catalog_from_document,
    load_catalog,
    load_escalation_actions,
)
from trustmesh.policy.catalog_build import (
    SOURCE,
    CatalogBuildError,
    access_level,
    build_catalog,
    convert_service,
    diff_summary,
    dump_catalog,
)
from trustmesh.policy.conditions import evaluate_conditions
from trustmesh.policy.context import RequestContext

ROOT = Path(__file__).resolve().parents[2]
PKG = ROOT / "packages" / "trustmesh" / "trustmesh"

STS = {
    "Name": "sts",
    "ServiceName": "AWS Security Token Service",
    "Actions": [
        {
            "Name": "AssumeRole",
            "ActionConditionKeys": ["sts:ExternalId", "aws:RequestTag/${TagKey}"],
            "Annotations": {"Properties": {"IsWrite": True}},
            "Resources": [{"Name": "role"}],
        },
        {"Name": "GetCallerIdentity", "Annotations": {"Properties": {}}},
        {"Annotations": {}},
    ],
    "ConditionKeys": [{"Name": "sts:ExternalId"}, {"Name": "sts:RoleSessionName"}],
}
IAM = {
    "Name": "iam",
    "Actions": [
        {"Name": "PassRole", "Annotations": {"Properties": {"IsWrite": True}}},
        {"Name": "ListRoles", "Annotations": {"Properties": {"IsList": True}}},
    ],
}
IAM_MORE = {
    "Name": "IAM",
    "Actions": [
        {"Name": "TagRole", "Annotations": {"Properties": {"IsTaggingOnly": True}}}
    ],
    "ConditionKeys": [{"Name": "iam:PassedToService"}],
}


def _fetcher(documents: dict[str, Any]) -> Any:
    def fetch(url: str) -> Any:
        return documents[url]

    return fetch


def _reference() -> dict[str, Any]:
    return {
        SOURCE: [
            {"service": "sts", "url": f"{SOURCE}v1/sts/sts.json"},
            {"service": "iam", "url": f"{SOURCE}v1/iam/iam.json"},
            {"service": "iam2", "url": f"{SOURCE}v1/iam/more.json"},
            {"nothing": True},
        ],
        f"{SOURCE}v1/sts/sts.json": STS,
        f"{SOURCE}v1/iam/iam.json": IAM,
        f"{SOURCE}v1/iam/more.json": IAM_MORE,
    }


# -- building -----------------------------------------------------------------------


def test_access_levels() -> None:
    assert (
        access_level({"IsPermissionManagement": True, "IsWrite": True})
        == "Permissions management"
    )
    assert access_level({"IsTaggingOnly": True, "IsWrite": True}) == "Tagging"
    assert access_level({"IsWrite": True}) == "Write"
    assert access_level({"IsList": True}) == "List"
    assert access_level({}) == "Read"


def test_build_and_dump_round_trip() -> None:
    import datetime as dt

    seen: list[str] = []
    doc = build_catalog(
        fetch=_fetcher(_reference()), today=dt.date(2026, 12, 16), progress=seen.append
    )
    assert sorted(seen) == ["iam", "iam", "sts"]
    assert doc["generated"] == "2026-12-16" and doc["version"] == 2
    assert list(doc["services"]) == ["iam", "sts"]  # sorted, duplicate prefix merged
    assert list(doc["services"]["iam"]["actions"]) == ["ListRoles", "PassRole", "TagRole"]
    assert doc["services"]["iam"]["condition_keys"] == ["iam:PassedToService"]
    role = doc["services"]["sts"]["actions"]["AssumeRole"]
    assert role == {
        "access": "Write",
        "resources": ["role"],
        "condition_keys": ["aws:RequestTag/${TagKey}", "sts:ExternalId"],
    }
    text = dump_catalog(doc)
    assert json.loads(text) == doc
    assert '        "AssumeRole": {"access":"Write"' in text  # one action per line


def test_build_errors() -> None:
    with pytest.raises(CatalogBuildError, match="empty or malformed"):
        build_catalog(fetch=_fetcher({SOURCE: []}))
    with pytest.raises(CatalogBuildError, match="not a service reference"):
        convert_service({"Name": "x"})
    with pytest.raises(CatalogBuildError, match="refusing to fetch"):
        catalog_build.fetch_json("https://example.com/x.json")


def test_fetch_json_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    calls: list[str] = []

    class Resp(io.BytesIO):
        def __enter__(self) -> Any:
            return self

        def __exit__(self, *a: object) -> None:
            pass

    def urlopen(request: Any, timeout: float = 0) -> Resp:
        calls.append(request.full_url)
        if len(calls) == 1:
            raise OSError("reset")
        return Resp(b'{"ok": 1}')

    monkeypatch.setattr(catalog_build.urllib.request, "urlopen", urlopen)
    assert catalog_build.fetch_json(SOURCE) == {"ok": 1} and len(calls) == 2

    def down(request: Any, timeout: float = 0) -> Resp:
        raise OSError("down")

    monkeypatch.setattr(catalog_build.urllib.request, "urlopen", down)
    with pytest.raises(CatalogBuildError, match="could not read"):
        catalog_build.fetch_json(SOURCE, attempts=2)


def test_diff_summary_reads_both_formats() -> None:
    old = {"services": {"iam": ["PassRole", "Gone"]}}
    new = {"services": {"iam": {"actions": {"PassRole": {}, "New": {}}}}}
    assert diff_summary(old, new) == {"added": ["iam:New"], "removed": ["iam:Gone"]}


# -- the bundled catalog --------------------------------------------------------------


def test_bundled_catalog_is_the_full_reference() -> None:
    catalog = load_catalog()
    assert catalog.version == 2 and catalog.source == SOURCE
    assert len(catalog.services) > 400 and len(catalog.all_actions) > 20000
    info = catalog.info("IAM:passrole")
    assert info is not None and info.access == "Write" and "role" in info.resources
    assert "iam:PassedToService" in info.condition_keys
    assert catalog.service_name("sts") != "sts" and catalog.service_name("nope") == "nope"
    assert catalog.info("madeup:Nothing") is None


def test_escalation_annotations_exist_in_the_catalog() -> None:
    catalog = load_catalog()
    curated = load_escalation_actions()
    assert len(curated) >= 150
    assert [a for a in curated if not catalog.knows(a)] == []
    # Exact case too, so the curated file matches what AWS publishes.
    assert [a for a in curated if catalog.info(a).action != a] == []  # type: ignore[union-attr]


def test_every_action_the_engine_names_exists() -> None:
    catalog = load_catalog()
    literal = re.compile(r'"([a-z0-9-]+):([A-Z][A-Za-z0-9]*)"')
    unknown: list[str] = []
    for path in [
        *(PKG / "reach").glob("*.py"),
        *(PKG / "graph").glob("*.py"),
        *(PKG / "remediate").glob("*.py"),
    ]:
        for service, action in literal.findall(path.read_text("utf-8")):
            if service in catalog.services and not catalog.knows(f"{service}:{action}"):
                unknown.append(f"{path.name}: {service}:{action}")
    assert unknown == []


def test_condition_keys() -> None:
    catalog = load_catalog()
    for key in (
        "sts:ExternalId",
        "aws:SourceIp",
        "AWS:SOURCEIP",
        "aws:RequestTag/env",
        "aws:PrincipalTag/team/x",
        "s3:x-amz-acl",
    ):
        assert catalog.knows_condition_key(key), key
    for key in ("aws:SorceIp", "sts:RoleSesionName", "made:up"):
        assert not catalog.knows_condition_key(key), key


def test_unknown_key_is_flagged_but_stays_unproven() -> None:
    typo = Condition(operator="StringEquals", key="aws:SorceIp", values=["10.0.0.1"])
    real = Condition(operator="StringEquals", key="sts:ExternalId", values=["x"])
    result = evaluate_conditions([typo, real], RequestContext.empty())
    assert not result.blocked
    assert result.unproven[0].endswith("(unproven, unknown condition key)")
    assert result.unproven[1].endswith("(unproven)")


def test_v1_catalog_and_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    v1 = catalog_from_document({"services": {"iam": ["PassRole"], "s3": ["GetObject"]}})
    assert (
        v1.version == 1
        and v1.knows("iam:passrole")
        and v1.info("iam:PassRole").access == ""
    )  # type: ignore[union-attr]
    assert v1.knows_condition_key("anything:AtAll")  # no keys known: flag nothing
    assert v1.expand_not_action(["iam:*"]) == {"s3:GetObject"}

    path = tmp_path / "cat.json"
    path.write_text(
        json.dumps(
            {
                "version": 2,
                "services": {
                    "x": {"name": "X", "condition_keys": [], "actions": {"Do": {}}}
                },
            }
        ),
        "utf-8",
    )
    monkeypatch.setenv(catalog_module.CATALOG_ENV, str(path))
    load_catalog.cache_clear()
    try:
        assert load_catalog().all_actions == ("x:Do",)
        info = json.loads(
            CliRunner().invoke(app, ["catalog", "info", "-f", "json"]).output
        )
        assert info["file"] == str(path) and info["actions"] == 1
    finally:
        monkeypatch.delenv(catalog_module.CATALOG_ENV)
        load_catalog.cache_clear()


# -- CLI -------------------------------------------------------------------------------


def test_cli_info_and_show() -> None:
    runner = CliRunner()
    info = runner.invoke(app, ["catalog", "info"])
    assert info.exit_code == 0 and "escalation actions" in info.output
    shown = json.loads(
        runner.invoke(app, ["catalog", "show", "iam:PassRole", "-f", "json"]).output
    )
    assert shown[0]["access"] == "Write"
    text = runner.invoke(
        app, ["catalog", "show", "s3:*", "--limit", "2"], env={"COLUMNS": "200"}
    )
    assert text.exit_code == 0 and "more (use --limit" in text.output
    assert runner.invoke(app, ["catalog", "show", "nope:Nope"]).exit_code == 2
    assert (
        runner.invoke(app, ["catalog", "show", "iam:PassRole", "-f", "xml"]).exit_code
        == 2
    )
    assert runner.invoke(app, ["catalog", "info", "-f", "xml"]).exit_code == 2


def test_cli_update(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake(**kwargs: Any) -> dict[str, Any]:
        return build_catalog(fetch=_fetcher(_reference()))

    monkeypatch.setattr(catalog_build, "build_catalog", fake)
    out = tmp_path / "fresh.json"
    result = CliRunner().invoke(
        app, ["catalog", "update", "-o", str(out)], env={"COLUMNS": "300"}
    )
    assert result.exit_code == 0, result.output
    assert (
        "2 services, 5 actions" in result.output and "TRUSTMESH_CATALOG=" in result.output
    )
    assert (
        json.loads(out.read_text("utf-8"))["services"]["sts"]["name"]
        == "AWS Security Token Service"
    )

    def broken(**kwargs: Any) -> dict[str, Any]:
        raise CatalogBuildError("could not read the index")

    monkeypatch.setattr(catalog_build, "build_catalog", broken)
    failed = CliRunner().invoke(app, ["catalog", "update", "-o", str(out)])
    assert failed.exit_code == 2 and "could not read the index" in failed.output


def test_refresh_workflow_is_review_only() -> None:
    yaml = pytest.importorskip("yaml")
    flow = yaml.safe_load(
        (ROOT / ".github/workflows/catalog-refresh.yml").read_text("utf-8")
    )
    assert flow["permissions"] == {"contents": "read"}
    steps = " ".join(str(s.get("run", "")) for s in flow["jobs"]["refresh"]["steps"])
    assert "gh pr create" in steps and "merge" not in steps
