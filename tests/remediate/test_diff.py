"""Tests for the remediation diff artifacts."""

from __future__ import annotations

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.remediate import to_json_patch, to_unified_diff
from trustmesh.remediate.model import EditKind, PolicyEdit

CI_POLICY = "arn:aws:iam::111122223333:policy/ci-deployer-permissions"


def test_json_patch_shape() -> None:
    edits = [
        PolicyEdit(EditKind.REMOVE_STATEMENT, CI_POLICY, "PassAdminRole"),
        PolicyEdit(
            EditKind.REMOVE_ACTION,
            CI_POLICY,
            "CreateLambda",
            action="lambda:CreateFunction",
        ),
    ]
    patch = to_json_patch(edits)
    assert patch[0] == {
        "op": "remove-statement",
        "policy_id": CI_POLICY,
        "sid": "PassAdminRole",
    }
    assert patch[1]["op"] == "remove-action"
    assert patch[1]["action"] == "lambda:CreateFunction"


def test_unified_diff_shows_removed_statement() -> None:
    env = build_starter_org()
    edit = PolicyEdit(EditKind.REMOVE_STATEMENT, CI_POLICY, "PassAdminRole")
    diff = to_unified_diff(env, edit)
    assert "PassAdminRole" in diff
    assert any(line.startswith("-") for line in diff.splitlines())
    assert "(before)" in diff and "(after)" in diff


def test_unified_diff_missing_statement_is_graceful() -> None:
    env = build_starter_org()
    edit = PolicyEdit(EditKind.REMOVE_STATEMENT, "does-not-exist", "Nope")
    diff = to_unified_diff(env, edit)
    assert "not found" in diff
