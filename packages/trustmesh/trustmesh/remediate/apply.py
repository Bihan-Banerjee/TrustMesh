"""Locate statements by (policy_id, sid) and apply edits to an environment copy.

The evaluator records provenance with policy ids in three shapes, all resolved
here:

- a key in ``env.policies`` (managed, resource-based, SCP, or boundary),
- ``"<role_arn>::trust"`` for a role's assume-role policy, and
- ``"<identity_arn>::<inline_name>"`` for an inline policy on an identity.

Because principal ARNs themselves contain ``::`` (for example
``arn:aws:iam::acct:user/x``), resolution checks ``env.policies`` first and only
then splits on the final ``::`` separator, which is the one TrustMesh added.

Edits are always applied to a deep copy of the environment, never in place, so
the simulator can compare before and after safely.
"""

from __future__ import annotations

from trustmesh.ir.models import Environment, Statement
from trustmesh.remediate.model import EditKind, PolicyEdit

_TRUST_SUFFIX = "::trust"


def resolve_statements(env: Environment, policy_id: str) -> list[Statement] | None:
    """Return the mutable statement list a policy id points at, or None."""

    policy = env.policies.get(policy_id)
    if policy is not None:
        return policy.statements

    if policy_id.endswith(_TRUST_SUFFIX):
        role_id = policy_id[: -len(_TRUST_SUFFIX)]
        role = env.identity_by_id(role_id)
        return role.trust_policy if role is not None else None

    if "::" in policy_id:
        identity_id, inline_name = policy_id.rsplit("::", 1)
        identity = env.identity_by_id(identity_id)
        if identity is not None:
            for inline in identity.inline_policies:
                if inline.name == inline_name:
                    return inline.statements
    return None


def get_statement(env: Environment, policy_id: str, sid: str) -> Statement | None:
    statements = resolve_statements(env, policy_id)
    if statements is None:
        return None
    for statement in statements:
        if statement.sid == sid:
            return statement
    return None


def apply_edit(env: Environment, edit: PolicyEdit) -> bool:
    """Apply one edit to ``env`` in place. Returns True if it changed anything.

    Callers pass a deep copy of the environment; this function does not copy.
    """

    statements = resolve_statements(env, edit.policy_id)
    if statements is None:
        return False

    if edit.kind is EditKind.REMOVE_STATEMENT:
        before = len(statements)
        statements[:] = [s for s in statements if s.sid != edit.sid]
        return len(statements) != before

    statement = next((s for s in statements if s.sid == edit.sid), None)
    if statement is None:
        return False

    if edit.kind is EditKind.REMOVE_ACTION and edit.action is not None:
        before_actions = list(statement.actions)
        statement.actions = [a for a in statement.actions if a != edit.action]
        return statement.actions != before_actions

    if edit.kind is EditKind.SCOPE_RESOURCE:
        statement.resources = list(edit.resources)
        return True

    return False


def apply_edits(env: Environment, edits: list[PolicyEdit]) -> Environment:
    """Return a deep copy of ``env`` with all edits applied."""

    working = env.model_copy(deep=True)
    for edit in edits:
        apply_edit(working, edit)
    return working
