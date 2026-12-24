"""Condition operator evaluation.

Implements the AWS condition operators TrustMesh supports and, crucially, is
honest about the ones it does not: an unknown operator yields
``ConditionOutcome.UNSUPPORTED`` and a key whose value is not in the context
yields ``ConditionOutcome.UNPROVEN``. Neither is silently treated as true.

Supported operator families: string (Equals, NotEquals, EqualsIgnoreCase, Like,
NotLike), Bool, numeric, Arn (Equals, Like, and their negations), IpAddress /
NotIpAddress (CIDR), date comparisons, and Null. The ``...IfExists`` suffix and
the ``ForAllValues:`` / ``ForAnyValue:`` set qualifiers are handled generically.

Aggregation across a statement's conditions is logical AND: any definitively
false condition blocks the statement; unproven or unsupported conditions leave
the statement conditionally applicable and are recorded for explanation.

An unproven condition on a key that no service in the action catalog defines
is marked "unknown condition key" in its explanation: it stays unproven.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from datetime import UTC, datetime

from trustmesh.ir.models import Condition
from trustmesh.policy.context import ConditionOutcome, ConditionResult, RequestContext
from trustmesh.policy.matching import py_wildcard_match

# A base matcher compares one policy value against one context value.
BaseMatcher = Callable[[str, str], bool]


def _string_equals(policy_value: str, ctx_value: str) -> bool:
    return policy_value == ctx_value


def _string_equals_ignore_case(policy_value: str, ctx_value: str) -> bool:
    return policy_value.lower() == ctx_value.lower()


def _string_like(policy_value: str, ctx_value: str) -> bool:
    return py_wildcard_match(policy_value, ctx_value, case_insensitive=False)


def _bool_equals(policy_value: str, ctx_value: str) -> bool:
    return policy_value.strip().lower() == ctx_value.strip().lower()


def _arn_like(policy_value: str, ctx_value: str) -> bool:
    return py_wildcard_match(policy_value, ctx_value, case_insensitive=False)


def _numeric(op: Callable[[float, float], bool]) -> BaseMatcher:
    def matcher(policy_value: str, ctx_value: str) -> bool:
        try:
            return op(float(ctx_value), float(policy_value))
        except ValueError:
            return False

    return matcher


def _ip_in_cidr(policy_value: str, ctx_value: str) -> bool:
    try:
        network = ipaddress.ip_network(policy_value, strict=False)
        address = ipaddress.ip_address(ctx_value)
    except ValueError:
        return False
    return address in network


def _parse_datetime(value: str) -> datetime | None:
    text = value.strip()
    try:
        if text.replace(".", "", 1).isdigit():
            return datetime.fromtimestamp(float(text), tz=UTC)
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed
    except (ValueError, OverflowError, OSError):
        # A malformed or out-of-range value is treated as unparseable rather than
        # crashing evaluation; the caller reports the condition as not matching.
        return None


def _date(op: Callable[[datetime, datetime], bool]) -> BaseMatcher:
    def matcher(policy_value: str, ctx_value: str) -> bool:
        policy_dt = _parse_datetime(policy_value)
        ctx_dt = _parse_datetime(ctx_value)
        if policy_dt is None or ctx_dt is None:
            return False
        return op(ctx_dt, policy_dt)

    return matcher


# Positive operators: the condition holds when a context value matches. Negative
# operators are derived from their positive base and inverted at aggregation.
_POSITIVE_BASES: dict[str, BaseMatcher] = {
    "StringEquals": _string_equals,
    "StringEqualsIgnoreCase": _string_equals_ignore_case,
    "StringLike": _string_like,
    "Bool": _bool_equals,
    "BinaryEquals": _string_equals,
    "ArnEquals": _string_equals,
    "ArnLike": _arn_like,
    "IpAddress": _ip_in_cidr,
    "NumericEquals": _numeric(lambda a, b: a == b),
    "NumericLessThan": _numeric(lambda a, b: a < b),
    "NumericLessThanEquals": _numeric(lambda a, b: a <= b),
    "NumericGreaterThan": _numeric(lambda a, b: a > b),
    "NumericGreaterThanEquals": _numeric(lambda a, b: a >= b),
    "DateEquals": _date(lambda a, b: a == b),
    "DateLessThan": _date(lambda a, b: a < b),
    "DateLessThanEquals": _date(lambda a, b: a <= b),
    "DateGreaterThan": _date(lambda a, b: a > b),
    "DateGreaterThanEquals": _date(lambda a, b: a >= b),
}

# Negative operators map to a positive base that is then inverted.
_NEGATIVE_TO_POSITIVE: dict[str, str] = {
    "StringNotEquals": "StringEquals",
    "StringNotEqualsIgnoreCase": "StringEqualsIgnoreCase",
    "StringNotLike": "StringLike",
    "ArnNotEquals": "ArnEquals",
    "ArnNotLike": "ArnLike",
    "NotIpAddress": "IpAddress",
    "NumericNotEquals": "NumericEquals",
    "DateNotEquals": "DateEquals",
}


def _evaluate_one(condition: Condition, context: RequestContext) -> ConditionOutcome:
    operator = condition.operator
    qualifier, operator = _split_qualifier(operator)
    if_exists = operator.endswith("IfExists")
    if if_exists:
        operator = operator[: -len("IfExists")]

    if operator == "Null":
        return _evaluate_null(condition, context)

    negative = operator in _NEGATIVE_TO_POSITIVE
    base_name = _NEGATIVE_TO_POSITIVE.get(operator, operator)
    base = _POSITIVE_BASES.get(base_name)
    if base is None:
        return ConditionOutcome.UNSUPPORTED

    if not context.has(condition.key):
        # IfExists means: if the key is absent, the condition passes.
        return ConditionOutcome.TRUE if if_exists else ConditionOutcome.UNPROVEN

    ctx_values = context.get(condition.key)
    return _apply_set_semantics(
        base=base,
        negative=negative,
        qualifier=qualifier,
        policy_values=condition.values,
        ctx_values=ctx_values,
    )


def _apply_set_semantics(
    *,
    base: BaseMatcher,
    negative: bool,
    qualifier: str,
    policy_values: list[str],
    ctx_values: tuple[str, ...],
) -> ConditionOutcome:
    def holds(ctx_value: str) -> bool:
        # A negated operator holds for one request value when that value matches
        # none of the policy values (AWS negates per value, then applies the set
        # qualifier): ForAnyValue:StringNotEquals on aws:TagKeys is true when any
        # requested key is outside the listed ones.
        hit = any(base(policy_value, ctx_value) for policy_value in policy_values)
        return not hit if negative else hit

    if qualifier == "ForAllValues":
        result = all(holds(v) for v in ctx_values)
    elif qualifier == "ForAnyValue" or not negative:
        result = any(holds(v) for v in ctx_values)
    else:
        # A negated operator without a qualifier: no request value may match.
        result = all(holds(v) for v in ctx_values)
    return ConditionOutcome.TRUE if result else ConditionOutcome.FALSE


def _evaluate_null(condition: Condition, context: RequestContext) -> ConditionOutcome:
    wants_absent = any(v.strip().lower() == "true" for v in condition.values)
    present = context.has(condition.key)
    if wants_absent:
        return ConditionOutcome.TRUE if not present else ConditionOutcome.FALSE
    return ConditionOutcome.TRUE if present else ConditionOutcome.FALSE


def _split_qualifier(operator: str) -> tuple[str, str]:
    for qualifier in ("ForAllValues", "ForAnyValue"):
        prefix = f"{qualifier}:"
        if operator.startswith(prefix):
            return qualifier, operator[len(prefix) :]
    return "", operator


def evaluate_conditions(
    conditions: list[Condition], context: RequestContext
) -> ConditionResult:
    """Evaluate a statement's whole condition block (logical AND)."""

    unproven: list[str] = []
    for condition in conditions:
        outcome = _evaluate_one(condition, context)
        if outcome is ConditionOutcome.FALSE:
            return ConditionResult(blocked=True)
        if outcome in (ConditionOutcome.UNPROVEN, ConditionOutcome.UNSUPPORTED):
            unproven.append(_describe(condition, outcome))
    return ConditionResult(blocked=False, unproven=tuple(unproven))


def _describe(condition: Condition, outcome: ConditionOutcome) -> str:
    values = ", ".join(condition.values)
    note = outcome.value
    if outcome is ConditionOutcome.UNPROVEN and not _key_is_known(condition.key):
        # Still unproven, never asserted: the catalog may lag a brand-new key. But
        # a key no service defines is most often a typo, so say so.
        note += ", unknown condition key"
    return f"{condition.operator} {condition.key} in [{values}] ({note})"


def _key_is_known(key: str) -> bool:
    from trustmesh.policy.catalog import load_catalog

    return load_catalog().knows_condition_key(key)


def is_supported_operator(operator: str) -> bool:
    """Whether TrustMesh can evaluate this operator when the key is known."""

    _, base = _split_qualifier(operator)
    if base.endswith("IfExists"):
        base = base[: -len("IfExists")]
    if base == "Null":
        return True
    return base in _POSITIVE_BASES or base in _NEGATIVE_TO_POSITIVE
