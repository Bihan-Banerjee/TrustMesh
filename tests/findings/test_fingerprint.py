"""Stable fingerprints: what they cover, what they ignore, and where they appear."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from trustmesh.cli.main import app
from trustmesh.formats import findings_to_sarif
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.ir.edges import EdgeVerb, PermissionEdge
from trustmesh.reach.model import EscalationKind, EscalationPath, compute_fingerprint
from trustmesh.reporting import build_report
from trustmesh.risk import score_environment


def _path(action: str = "sts:AssumeRole", sid: str = "A") -> EscalationPath:
    from trustmesh.ir.edges import StatementRef

    edge = PermissionEdge(
        src="arn:aws:iam::1:user/a",
        dst="arn:aws:iam::1:role/admin",
        verb=EdgeVerb.CAN_ASSUME,
        action=action,
        granted_by=[StatementRef(policy_id="p", sid=sid, kind="trust")],
    )
    return EscalationPath(
        source_id=edge.src,
        target_id=edge.dst,
        kind=EscalationKind.REACH_ADMIN,
        edges=(edge,),
        technique_ids=("sts-assume-role",),
    )


def test_fingerprint_ignores_action_and_statement_but_not_route() -> None:
    base = _path()
    assert (
        base.fingerprint() == _path(action="sts:AssumeRoleWithWebIdentity").fingerprint()
    )
    assert base.fingerprint() == _path(sid="Reworded").fingerprint()
    # The display id does include the action.
    assert base.finding_id() != _path(action="sts:AssumeRoleWithWebIdentity").finding_id()
    assert len(base.fingerprint()) == 32 and int(base.fingerprint(), 16) >= 0


def test_fingerprint_inputs() -> None:
    a = compute_fingerprint(["x", "y"], ["can-assume"], ["t2", "t1"])
    assert a == compute_fingerprint(["x", "y"], ["can-assume"], ["t1", "t2", "t1"])
    assert a != compute_fingerprint(["y", "x"], ["can-assume"], ["t1", "t2"])
    assert a != compute_fingerprint(["x", "y"], ["can-run-as"], ["t1", "t2"])
    assert a != compute_fingerprint(["x", "y"], ["can-assume"], ["t1"])


def test_fingerprints_are_unique_and_everywhere() -> None:
    env = build_starter_org()
    _, scored = score_environment(env)
    fps = [s.path.fingerprint() for s in scored]
    assert len(set(fps)) == len(fps)
    report = build_report(env)
    assert [f["fingerprint"] for f in report["findings"]] == fps
    assert report["suppressed_count"] == 0
    sarif = findings_to_sarif(env.environment_id, scored)
    result = sarif["runs"][0]["results"][0]
    assert result["partialFingerprints"]["trustmesh/fingerprint/v1"] == fps[0]
    assert result["properties"]["fingerprint"] == fps[0]
    assert "suppressions" not in result


def test_baseline_uses_fingerprints(tmp_path) -> None:  # type: ignore[no-untyped-def]
    # Rewording a statement (same route) is not a new path for the gate.
    env = build_starter_org()
    base = tmp_path / "base.json"
    base.write_text(json.dumps(env.model_dump(mode="json", exclude_none=True)), "utf-8")
    data = env.model_dump(mode="json", exclude_none=True)
    text = json.dumps(data).replace('"AllowCiAssume"', '"AllowCiAssumeV2"')
    current = tmp_path / "current.json"
    current.write_text(text, "utf-8")
    result = CliRunner().invoke(
        app,
        [
            "check",
            str(current),
            "--baseline",
            str(base),
            "--fail-on",
            "none",
            "--no-suppressions",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "0 new since baseline" in result.output
