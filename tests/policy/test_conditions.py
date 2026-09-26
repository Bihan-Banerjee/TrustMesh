"""Unit tests for condition operator evaluation."""

from __future__ import annotations

from trustmesh.ir.models import Condition
from trustmesh.policy.conditions import evaluate_conditions, is_supported_operator
from trustmesh.policy.context import RequestContext


def ctx(**values: str) -> RequestContext:
    return RequestContext(values={k: (v,) for k, v in values.items()})


def test_string_equals_true_when_context_matches() -> None:
    conditions = [
        Condition(operator="StringEquals", key="aws:username", values=["alice"])
    ]
    result = evaluate_conditions(conditions, ctx(**{"aws:username": "alice"}))
    assert result.fully_proven


def test_string_equals_false_blocks_statement() -> None:
    conditions = [Condition(operator="StringEquals", key="aws:username", values=["bob"])]
    result = evaluate_conditions(conditions, ctx(**{"aws:username": "alice"}))
    assert result.blocked


def test_missing_key_is_unproven_not_false() -> None:
    conditions = [
        Condition(operator="StringEquals", key="aws:username", values=["alice"])
    ]
    result = evaluate_conditions(conditions, RequestContext.empty())
    assert not result.blocked
    assert result.conditional


def test_if_exists_passes_when_key_absent() -> None:
    conditions = [
        Condition(operator="StringEqualsIfExists", key="aws:username", values=["alice"])
    ]
    result = evaluate_conditions(conditions, RequestContext.empty())
    assert result.fully_proven


def test_ip_address_cidr() -> None:
    conditions = [
        Condition(operator="IpAddress", key="aws:SourceIp", values=["10.0.0.0/8"])
    ]
    assert evaluate_conditions(
        conditions, ctx(**{"aws:SourceIp": "10.1.2.3"})
    ).fully_proven
    assert evaluate_conditions(conditions, ctx(**{"aws:SourceIp": "192.168.0.1"})).blocked


def test_not_ip_address_inverts() -> None:
    conditions = [
        Condition(operator="NotIpAddress", key="aws:SourceIp", values=["10.0.0.0/8"])
    ]
    assert evaluate_conditions(
        conditions, ctx(**{"aws:SourceIp": "192.168.0.1"})
    ).fully_proven
    assert evaluate_conditions(conditions, ctx(**{"aws:SourceIp": "10.1.2.3"})).blocked


def test_bool_operator() -> None:
    conditions = [
        Condition(operator="Bool", key="aws:MultiFactorAuthPresent", values=["true"])
    ]
    yes = ctx(**{"aws:MultiFactorAuthPresent": "true"})
    no = ctx(**{"aws:MultiFactorAuthPresent": "false"})
    assert evaluate_conditions(conditions, yes).fully_proven
    assert evaluate_conditions(conditions, no).blocked


def test_arn_like_wildcard() -> None:
    conditions = [
        Condition(
            operator="ArnLike",
            key="aws:SourceArn",
            values=["arn:aws:s3:::acme-*"],
        )
    ]
    hit = ctx(**{"aws:SourceArn": "arn:aws:s3:::acme-data-lake"})
    miss = ctx(**{"aws:SourceArn": "arn:aws:s3:::other-bucket"})
    assert evaluate_conditions(conditions, hit).fully_proven
    assert evaluate_conditions(conditions, miss).blocked


def test_date_comparison() -> None:
    conditions = [
        Condition(
            operator="DateLessThan",
            key="aws:CurrentTime",
            values=["2030-01-01T00:00:00Z"],
        )
    ]
    before = ctx(**{"aws:CurrentTime": "2026-01-01T00:00:00Z"})
    after = ctx(**{"aws:CurrentTime": "2031-01-01T00:00:00Z"})
    assert evaluate_conditions(conditions, before).fully_proven
    assert evaluate_conditions(conditions, after).blocked


def test_null_operator() -> None:
    must_be_absent = [
        Condition(operator="Null", key="aws:TokenIssueTime", values=["true"])
    ]
    must_be_present = [
        Condition(operator="Null", key="aws:TokenIssueTime", values=["false"])
    ]
    empty = RequestContext.empty()
    present = ctx(**{"aws:TokenIssueTime": "2026-01-01T00:00:00Z"})
    assert evaluate_conditions(must_be_absent, empty).fully_proven
    assert evaluate_conditions(must_be_absent, present).blocked
    assert evaluate_conditions(must_be_present, present).fully_proven
    assert evaluate_conditions(must_be_present, empty).blocked


def test_unsupported_operator_is_conditional_not_dropped() -> None:
    conditions = [
        Condition(operator="StringWeirdOperator", key="aws:whatever", values=["x"])
    ]
    result = evaluate_conditions(conditions, RequestContext.empty())
    assert not result.blocked
    assert result.conditional
    assert not is_supported_operator("StringWeirdOperator")
    assert is_supported_operator("StringEquals")
    assert is_supported_operator("ForAnyValue:StringLike")


def test_for_all_values_qualifier() -> None:
    conditions = [
        Condition(
            operator="ForAllValues:StringEquals",
            key="aws:TagKeys",
            values=["team", "env"],
        )
    ]
    ok = RequestContext(values={"aws:TagKeys": ("team", "env")})
    bad = RequestContext(values={"aws:TagKeys": ("team", "secret")})
    assert evaluate_conditions(conditions, ok).fully_proven
    assert evaluate_conditions(conditions, bad).blocked
