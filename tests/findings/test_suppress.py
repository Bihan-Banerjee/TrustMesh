"""Suppressions: parsing, matching, expiry, and the check and monitor commands."""

from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from trustmesh.cli.main import app
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.monitor.drift import detect_drift
from trustmesh.reporting import build_report
from trustmesh.risk import score_environment
from trustmesh.suppress import (
    SuppressionError,
    apply,
    discover,
    load,
    parse,
    summarize,
)

ROOT = Path(__file__).resolve().parents[2]
STARTER = ROOT / "scenarios" / "starter-org" / "environment.json"
TODAY = dt.date(2026, 12, 16)
ANSI = re.compile(r"\x1b\[[0-9;]*m")
BOX = re.compile("[\u2500-\u257f]")


def _plain(text: str) -> str:
    # Drop colour codes and the error box Rich draws (it wraps on narrow CI
    # terminals, so its borders can land inside a sentence).
    text = BOX.sub(" ", ANSI.sub("", text))
    return " ".join(text.split())


def _rule(**kw: object) -> dict[str, object]:
    base: dict[str, object] = {
        "justification": "accepted risk",
        "owner": "team",
        "expires": "2027-01-01",
    }
    base.update(kw)
    return base


def _scored():  # type: ignore[no-untyped-def]
    return score_environment(build_starter_org())[1]


def test_rules_match_by_fingerprint_id_and_glob() -> None:
    scored = _scored()
    fp = scored[0].path.fingerprint()
    sup = parse(
        {
            "version": 1,
            "suppressions": [
                _rule(fingerprint=fp.upper()),
                _rule(finding_id="tm-00a431fc14"),
                _rule(
                    match={
                        "source": "arn:aws:iam::*:role/ci-*",
                        "technique": "passrole-*",
                    }
                ),
            ],
        }
    )
    applied = apply(scored, sup, TODAY)
    ids = {s.path.finding_id() for s, _ in applied.suppressed}
    assert ids == {scored[0].path.finding_id(), "tm-00a431fc14", "tm-685be0fa09"}
    assert len(applied.kept) == len(scored) - 3
    assert applied.expired == [] and applied.unused == []


def test_kind_and_target_match() -> None:
    sup = parse(
        {"suppressions": [_rule(match={"kind": "self-escalation", "target": "*alice"})]}
    )
    applied = apply(_scored(), sup, TODAY)
    assert [s.path.finding_id() for s, _ in applied.suppressed] == ["tm-00a431fc14"]


def test_expired_rules_stop_applying_and_unused_are_reported() -> None:
    sup = parse(
        {
            "suppressions": [
                _rule(finding_id="tm-00a431fc14", expires="2026-12-15"),
                _rule(finding_id="tm-nothing"),
            ]
        }
    )
    applied = apply(_scored(), sup, TODAY)
    assert applied.suppressed == []
    assert [r.finding_id for r in applied.expired] == ["tm-00a431fc14"]
    assert [r.finding_id for r in applied.unused] == ["tm-nothing"]
    lines = list(summarize(applied))
    assert any("expired on 2026-12-15" in line for line in lines)
    assert any("matched nothing" in line for line in lines)
    # The expiry day itself still counts.
    sup = parse({"suppressions": [_rule(finding_id="tm-00a431fc14", expires=TODAY)]})
    assert len(apply(_scored(), sup, TODAY).suppressed) == 1


def test_no_suppressions_keeps_everything() -> None:
    scored = _scored()
    applied = apply(scored, None)
    assert applied.kept == list(scored) and list(summarize(applied)) == []
    assert parse(None).rules == []


@pytest.mark.parametrize(
    ("doc", "message"),
    [
        ([], "expected a mapping"),
        ({"rules": []}, "unknown top-level keys"),
        ({"version": 2}, "unsupported version"),
        ({"suppressions": {}}, "must be a list"),
        ({"suppressions": ["x"]}, "must be a mapping"),
        ({"suppressions": [_rule()]}, "exactly one of"),
        ({"suppressions": [_rule(finding_id="a", fingerprint="b")]}, "exactly one of"),
        ({"suppressions": [_rule(finding_id="a", note="x")]}, "unknown keys"),
        ({"suppressions": [_rule(finding_id="a", owner="")]}, "owner is required"),
        (
            {"suppressions": [_rule(finding_id="a", justification=None)]},
            "justification is required",
        ),
        (
            {"suppressions": [_rule(finding_id="a", expires="soon")]},
            "expires must be a date",
        ),
        (
            {"suppressions": [_rule(finding_id="a", expires=None)]},
            "expires must be a date",
        ),
        ({"suppressions": [_rule(finding_id="")]}, "non-empty text"),
        ({"suppressions": [_rule(match={})]}, "non-empty mapping"),
        ({"suppressions": [_rule(match={"actor": "x"})]}, "match supports"),
        ({"suppressions": [_rule(match={"source": 3})]}, "non-empty text"),
        (
            {"suppressions": [_rule(match={"source": "*", "target": "**"})]},
            "only wildcards",
        ),
    ],
)
def test_invalid_files_are_rejected_with_the_entry(doc: object, message: str) -> None:
    with pytest.raises(SuppressionError, match=message):
        parse(doc)


def test_load_yaml_json_and_discovery(tmp_path: Path) -> None:
    yml = tmp_path / ".trustmesh.yml"
    yml.write_text(
        "version: 1\nsuppressions:\n  - finding_id: tm-00a431fc14\n"
        "    justification: ok\n    owner: me\n    expires: 2027-01-01\n",
        "utf-8",
    )
    assert load(yml).rules[0].expires == dt.date(2027, 1, 1)
    js = tmp_path / "s.json"
    js.write_text(json.dumps({"suppressions": [_rule(finding_id="x")]}), "utf-8")
    assert load(js).rules[0].finding_id == "x"
    assert discover(None, False, cwd=tmp_path) is not None
    assert discover(None, True, cwd=tmp_path) is None
    assert discover(None, False, cwd=tmp_path / "nowhere") is None
    assert discover(js, False).rules[0].finding_id == "x"  # type: ignore[union-attr]
    bad = tmp_path / "bad.yml"
    bad.write_text("suppressions: [unclosed", "utf-8")
    with pytest.raises(SuppressionError, match="not valid YAML"):
        load(bad)
    with pytest.raises(SuppressionError, match="no such suppressions file"):
        load(tmp_path / "missing.yml")


def test_report_marks_suppressed_findings() -> None:
    sup = parse({"suppressions": [_rule(finding_id="tm-00a431fc14")]})
    report = build_report(build_starter_org(), sup)
    marked = [f for f in report["findings"] if "suppressed" in f]
    assert [f["id"] for f in marked] == ["tm-00a431fc14"]
    assert marked[0]["suppressed"]["owner"] == "team"
    assert report["suppressed_count"] == 1 and len(report["findings"]) == 6


def test_drift_ignores_accepted_new_paths() -> None:
    from trustmesh.ir.models import Environment

    current = build_starter_org()
    baseline = Environment(
        environment_id=current.environment_id, accounts=[], identities=[]
    )
    alert = detect_drift(baseline, current)
    assert len(alert.new_paths) == 6 and alert.suppressed == 0
    sup = parse(
        {"suppressions": [_rule(finding_id="tm-00a431fc14", expires="2999-01-01")]}
    )
    alert = detect_drift(baseline, current, sup)
    assert len(alert.new_paths) == 5 and alert.suppressed == 1
    assert alert.to_dict()["suppressed"] == 1
    assert all(p.fingerprint for p in alert.new_paths)


# -- CLI ------------------------------------------------------------------------


def _write(tmp_path: Path, rules: list[dict[str, object]]) -> Path:
    path = tmp_path / "sup.yml"
    path.write_text(json.dumps({"version": 1, "suppressions": rules}), "utf-8")
    return path


def test_check_honors_suppressions_and_marks_sarif(tmp_path: Path) -> None:
    from trustmesh.risk import score_environment as score

    ids = [s.path.finding_id() for s in score(build_starter_org())[1]]
    sup = _write(tmp_path, [_rule(finding_id=i, expires="2999-01-01") for i in ids])
    sarif = tmp_path / "out.sarif"
    result = CliRunner().invoke(
        app, ["check", str(STARTER), "--suppressions", str(sup), "--sarif", str(sarif)]
    )
    assert result.exit_code == 0, result.output
    out = _plain(result.output)
    assert "0 escalation findings" in out and "6 finding(s) suppressed" in out
    results = json.loads(sarif.read_text("utf-8"))["runs"][0]["results"]
    assert len(results) == 6
    assert all(r["suppressions"][0]["status"] == "accepted" for r in results)


def test_check_expired_suppression_fails_again(tmp_path: Path) -> None:
    sup = _write(tmp_path, [_rule(match={"source": "arn:*"}, expires="2000-01-01")])
    result = CliRunner().invoke(app, ["check", str(STARTER), "--suppressions", str(sup)])
    assert result.exit_code == 1
    assert "no longer applies" in _plain(result.output)


def test_check_bad_suppressions_is_a_usage_error(tmp_path: Path) -> None:
    sup = _write(tmp_path, [{"finding_id": "x"}])
    result = CliRunner().invoke(app, ["check", str(STARTER), "--suppressions", str(sup)])
    assert result.exit_code == 2 and "justification is required" in _plain(result.output)


def test_check_discovers_trustmesh_yml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".trustmesh.yml").write_text(
        json.dumps(
            {"suppressions": [_rule(match={"source": "arn:*"}, expires="2999-01-01")]}
        ),
        "utf-8",
    )
    found = CliRunner().invoke(app, ["check", str(STARTER)])
    assert found.exit_code == 0, found.output
    ignored = CliRunner().invoke(app, ["check", str(STARTER), "--no-suppressions"])
    assert ignored.exit_code == 1
    dashboard = CliRunner().invoke(app, ["dashboard", str(STARTER), "-f", "json"])
    assert json.loads(dashboard.output)["suppressed"] == 6


def test_monitor_reports_suppressed(tmp_path: Path) -> None:
    from trustmesh.ir.models import Environment

    empty = tmp_path / "empty.json"
    empty.write_text(
        Environment(
            environment_id="starter-org", accounts=[], identities=[]
        ).model_dump_json(),
        "utf-8",
    )
    sup = _write(tmp_path, [_rule(finding_id="tm-00a431fc14", expires="2999-01-01")])
    result = CliRunner().invoke(
        app,
        ["monitor", str(STARTER), "--against", str(empty), "--suppressions", str(sup)],
    )
    assert result.exit_code == 0, result.output
    assert "5 new" in _plain(result.output) and "1 suppressed" in _plain(result.output)
