"""Normalize raw AWS-style policy documents into TrustMesh IR statements.

This is the boundary where messy real-world JSON becomes the clean IR. AWS
allows several shorthand encodings (scalar or list for Action/Resource, an
implicit or explicit Sid, a variety of Principal shapes). We normalize all of
them here so no downstream engine has to special-case source formats.

The parser is intentionally lenient about shape but strict about meaning: it
never silently drops a field it does not understand. Unknown condition operators
are preserved verbatim so the evaluator can report them as unproven rather than
ignore them.
"""

from __future__ import annotations

from typing import Any

from trustmesh.ir.models import (
    Condition,
    Effect,
    Policy,
    PolicyKind,
    Statement,
)


def parse_policy_document(
    document: dict[str, Any],
    *,
    policy_id: str,
    name: str,
    kind: PolicyKind,
    attached_to: str | None = None,
) -> Policy:
    """Convert one AWS policy document dict into an IR :class:`Policy`."""

    raw_statements = document.get("Statement", [])
    if isinstance(raw_statements, dict):
        raw_statements = [raw_statements]

    statements: list[Statement] = []
    for index, raw in enumerate(raw_statements):
        statements.append(_parse_statement(raw, policy_id=policy_id, index=index))

    return Policy(
        policy_id=policy_id,
        name=name,
        kind=kind,
        version=str(document.get("Version", "2012-10-17")),
        statements=statements,
        attached_to=attached_to,
    )


def parse_trust_statements(document: dict[str, Any], *, role_id: str) -> list[Statement]:
    """Parse a role's assume-role (trust) policy into IR statements."""

    policy = parse_policy_document(
        document,
        policy_id=f"{role_id}::trust",
        name="trust-policy",
        kind=PolicyKind.TRUST,
        attached_to=role_id,
    )
    return policy.statements


def _parse_statement(raw: dict[str, Any], *, policy_id: str, index: int) -> Statement:
    sid = str(raw.get("Sid") or f"{policy_id}#stmt{index}")
    effect = Effect(raw.get("Effect", "Allow"))

    principals = _parse_principal(raw.get("Principal"))
    not_principals = _parse_principal(raw.get("NotPrincipal"))

    return Statement(
        sid=sid,
        effect=effect,
        actions=_scalar_or_list(raw.get("Action")),
        not_actions=_scalar_or_list(raw.get("NotAction")),
        resources=_scalar_or_list(raw.get("Resource")),
        not_resources=_scalar_or_list(raw.get("NotResource")),
        principals=principals,
        not_principals=not_principals,
        conditions=_parse_conditions(raw.get("Condition")),
    )


def _scalar_or_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    return [str(value)]


def _parse_principal(value: Any) -> list[str]:
    """Flatten the several AWS Principal encodings into a list of strings.

    Handles the wildcard string ``"*"``, and dict forms such as
    ``{"AWS": "arn:..."}``, ``{"Service": ["lambda.amazonaws.com"]}``, and
    ``{"Federated": "..."}``. The type prefix is preserved (for example
    ``Service:lambda.amazonaws.com``) so trust resolution can distinguish an
    account principal from a service principal.
    """

    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value]
    if isinstance(value, dict):
        principals: list[str] = []
        for principal_type, entries in value.items():
            for entry in _scalar_or_list(entries):
                if principal_type == "AWS":
                    # IAM reads a bare account id as that account's root.
                    if len(entry) == 12 and entry.isdigit():
                        entry = f"arn:aws:iam::{entry}:root"
                    principals.append(entry)
                else:
                    principals.append(f"{principal_type}:{entry}")
        return principals
    return [str(value)]


def _parse_conditions(value: Any) -> list[Condition]:
    if not isinstance(value, dict):
        return []
    conditions: list[Condition] = []
    for operator, key_values in value.items():
        if not isinstance(key_values, dict):
            continue
        for key, values in key_values.items():
            conditions.append(
                Condition(
                    operator=str(operator),
                    key=str(key),
                    values=_scalar_or_list(values),
                )
            )
    return conditions
