"""Condition operators, set qualifiers, request context and matcher selection."""

from __future__ import annotations

import pytest

from trustmesh.ir.models import Condition
from trustmesh.policy import matching
from trustmesh.policy.conditions import evaluate_conditions, is_supported_operator
from trustmesh.policy.context import RequestContext


def _outcome(
    operator: str, key: str, values: list[str], context: dict[str, tuple[str, ...]]
) -> str:
    result = evaluate_conditions(
        [Condition(operator=operator, key=key, values=values)], RequestContext(context)
    )
    if result.blocked:
        return "false"
    return "unproven" if result.unproven else "true"


@pytest.mark.parametrize(
    ("operator", "values", "actual", "expected"),
    [
        ("StringEqualsIgnoreCase", ["Prod"], "PROD", "true"),
        ("StringNotEqualsIgnoreCase", ["Prod"], "prod", "false"),
        ("StringLike", ["dev-*"], "dev-42", "true"),
        ("StringNotLike", ["dev-*"], "prod-1", "true"),
        ("NumericLessThan", ["10"], "3", "true"),
        ("NumericGreaterThanEquals", ["10"], "3", "false"),
        ("NumericEquals", ["10"], "ten", "false"),
        ("NumericNotEquals", ["10"], "11", "true"),
        ("IpAddress", ["not-a-cidr"], "10.0.0.1", "false"),
        ("DateLessThan", ["2030-01-01T00:00:00Z"], "1700000000", "true"),
        ("DateGreaterThan", ["2020-01-01T00:00:00"], "2024-06-01T12:00:00+02:00", "true"),
        ("DateEquals", ["yesterday"], "2024-01-01T00:00:00Z", "false"),
        ("DateEquals", ["2024-01-01T00:00:00Z"], "9" * 30, "false"),
        ("DateNotEquals", ["2024-01-01T00:00:00Z"], "2024-01-02T00:00:00Z", "true"),
    ],
)
def test_operators(operator: str, values: list[str], actual: str, expected: str) -> None:
    assert _outcome(operator, "k", values, {"k": (actual,)}) == expected


def test_tag_key_guards_negate_per_value() -> None:
    allowed = ["environment", "cost-center"]
    tags = {"aws:TagKeys": ("environment", "evil")}
    only_allowed = {"aws:TagKeys": ("environment",)}
    # Deny if any requested key is outside the allow list.
    assert _outcome("ForAnyValue:StringNotEquals", "aws:TagKeys", allowed, tags) == "true"
    assert (
        _outcome("ForAnyValue:StringNotEquals", "aws:TagKeys", allowed, only_allowed)
        == "false"
    )
    # True only when no requested key is in the list.
    assert (
        _outcome("ForAllValues:StringNotEquals", "aws:TagKeys", allowed, tags) == "false"
    )
    assert (
        _outcome(
            "ForAllValues:StringNotEquals",
            "aws:TagKeys",
            allowed,
            {"aws:TagKeys": ("a", "b")},
        )
        == "true"
    )
    assert _outcome("ForAnyValue:StringEquals", "aws:TagKeys", allowed, tags) == "true"
    assert _outcome("ForAllValues:StringEquals", "aws:TagKeys", allowed, tags) == "false"
    # Without a qualifier a negated operator needs every value to miss.
    assert _outcome("StringNotEquals", "aws:TagKeys", allowed, tags) == "false"


def test_supported_operator_names() -> None:
    assert is_supported_operator("ForAnyValue:StringLikeIfExists")
    assert is_supported_operator("NullIfExists")
    assert is_supported_operator("Null")
    assert is_supported_operator("ArnNotLike")
    assert not is_supported_operator("StringSoundsLike")


def test_request_context_lookups_and_overrides_ignore_case() -> None:
    base = RequestContext({"aws:sourceip": ("10.0.0.1",)})
    assert base.get("aws:SourceIp") == ("10.0.0.1",)
    assert base.get("aws:UserAgent") == ()
    merged = base.merged({"aws:SourceIp": ("203.0.113.5",)})
    assert merged.get("AWS:SOURCEIP") == ("203.0.113.5",)
    assert len(merged.values) == 1


def test_the_python_matchers_stand_in_without_the_native_core(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    native = matching.backend_name()
    monkeypatch.setattr(matching, "HAVE_NATIVE", False)
    assert matching._select_wildcard_match() is matching.py_wildcard_match
    assert matching._select_expand_matches() is matching.py_expand_matches
    assert matching.backend_name() == "python reference"
    monkeypatch.setattr(matching, "HAVE_NATIVE", True)
    monkeypatch.setattr(matching, "_native_version", None)
    assert matching.backend_name() == "native trustmesh_core unknown"
    assert native
