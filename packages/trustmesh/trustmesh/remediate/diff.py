"""Emit remediations as applicable artifacts: a JSON patch and a unified diff.

The JSON patch is a machine-applicable list of operations (one per edit). The
unified diff renders the affected policy document before and after the edit, in
the PR-review style a human would read, so a remediation can be dropped straight
into a change request.
"""

from __future__ import annotations

import difflib
import json
from typing import Any

from trustmesh.ir.models import Environment, Statement
from trustmesh.remediate.apply import apply_edits, resolve_statements
from trustmesh.remediate.model import PolicyEdit


def to_json_patch(edits: list[PolicyEdit]) -> list[dict[str, Any]]:
    """Serialize edits as a machine-applicable patch."""

    patch: list[dict[str, Any]] = []
    for edit in edits:
        entry: dict[str, Any] = {
            "op": edit.kind.value,
            "policy_id": edit.policy_id,
            "sid": edit.sid,
        }
        if edit.action is not None:
            entry["action"] = edit.action
        if edit.resources:
            entry["resources"] = list(edit.resources)
        patch.append(entry)
    return patch


def to_unified_diff(env: Environment, edit: PolicyEdit) -> str:
    """Render a unified diff of the policy document affected by one edit."""

    before_statements = resolve_statements(env, edit.policy_id)
    if before_statements is None:
        return f"# statement {edit.policy_id} Sid {edit.sid} not found\n"

    after_env = apply_edits(env, [edit])
    after_statements = resolve_statements(after_env, edit.policy_id) or []

    before_text = _render(before_statements)
    after_text = _render(after_statements)
    diff = difflib.unified_diff(
        before_text.splitlines(keepends=True),
        after_text.splitlines(keepends=True),
        fromfile=f"{edit.policy_id} (before)",
        tofile=f"{edit.policy_id} (after)",
    )
    return "".join(diff)


def _render(statements: list[Statement]) -> str:
    payload = [s.model_dump(mode="json", exclude_defaults=True) for s in statements]
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"
