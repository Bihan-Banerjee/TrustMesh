"""Tests for statement resolution and edit application."""

from __future__ import annotations

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.remediate.apply import apply_edits, get_statement, resolve_statements
from trustmesh.remediate.model import EditKind, PolicyEdit

CI_POLICY = "arn:aws:iam::111122223333:policy/ci-deployer-permissions"
ADMIN_TRUST = "arn:aws:iam::111122223333:role/admin::trust"
ALICE_INLINE = "arn:aws:iam::111122223333:user/alice::self-service-iam"


def test_resolve_managed_policy() -> None:
    env = build_starter_org()
    statements = resolve_statements(env, CI_POLICY)
    assert statements is not None
    assert any(s.sid == "PassAdminRole" for s in statements)


def test_resolve_trust_policy() -> None:
    env = build_starter_org()
    statements = resolve_statements(env, ADMIN_TRUST)
    assert statements is not None
    assert any(s.sid == "AllowCiAssume" for s in statements)


def test_resolve_inline_policy_despite_double_colon_in_arn() -> None:
    env = build_starter_org()
    statements = resolve_statements(env, ALICE_INLINE)
    assert statements is not None
    assert any(s.sid == "SelfAttach" for s in statements)


def test_apply_edits_does_not_mutate_original() -> None:
    env = build_starter_org()
    edit = PolicyEdit(EditKind.REMOVE_STATEMENT, CI_POLICY, "PassAdminRole")
    after = apply_edits(env, [edit])

    assert get_statement(env, CI_POLICY, "PassAdminRole") is not None
    assert get_statement(after, CI_POLICY, "PassAdminRole") is None


def test_remove_action_edit() -> None:
    env = build_starter_org()
    edit = PolicyEdit(
        EditKind.REMOVE_ACTION, ALICE_INLINE, "SelfAttach", action="iam:AttachUserPolicy"
    )
    after = apply_edits(env, [edit])
    statement = get_statement(after, ALICE_INLINE, "SelfAttach")
    assert statement is not None
    assert "iam:AttachUserPolicy" not in statement.actions
    assert "iam:ListPolicies" in statement.actions


def test_scope_resource_edit() -> None:
    env = build_starter_org()
    edit = PolicyEdit(
        EditKind.SCOPE_RESOURCE,
        CI_POLICY,
        "CreateLambda",
        resources=("arn:aws:lambda:us-east-1:111122223333:function:safe-*",),
    )
    after = apply_edits(env, [edit])
    statement = get_statement(after, CI_POLICY, "CreateLambda")
    assert statement is not None
    assert statement.resources == [
        "arn:aws:lambda:us-east-1:111122223333:function:safe-*"
    ]
