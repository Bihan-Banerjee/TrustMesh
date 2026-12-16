"""SCPs per level of the organization, and resource control policies."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from trustmesh.ir.models import (
    Account,
    Effect,
    Environment,
    Identity,
    IdentityType,
    InlinePolicy,
    Policy,
    PolicyKind,
    Resource,
    Statement,
)
from trustmesh.policy.evaluator import DecisionEffect, evaluate

ACCT = "111111111111"
MGMT = "999999999999"
BUCKET = "arn:aws:s3:::data"


def _allow(*actions: str, sid: str = "A") -> Statement:
    return Statement(sid=sid, effect=Effect.ALLOW, actions=list(actions), resources=["*"])


def _deny(*actions: str, sid: str = "D") -> Statement:
    return Statement(sid=sid, effect=Effect.DENY, actions=list(actions), resources=["*"])


def _policy(pid: str, kind: PolicyKind, *stmts: Statement) -> Policy:
    return Policy(policy_id=pid, name=pid, kind=kind, statements=list(stmts))


POLICIES = {
    "full": _policy("full", PolicyKind.SCP, _allow("*")),
    "s3-only": _policy("s3-only", PolicyKind.SCP, _allow("s3:*")),
    "iam-only": _policy("iam-only", PolicyKind.SCP, _allow("iam:*")),
    "no-delete": _policy("no-delete", PolicyKind.SCP, _deny("s3:DeleteBucket")),
    "rcp-full": _policy("rcp-full", PolicyKind.RCP, _allow("*")),
    "rcp-no-put": _policy("rcp-no-put", PolicyKind.RCP, _deny("s3:PutObject")),
    "rcp-get-only": _policy("rcp-get-only", PolicyKind.RCP, _allow("s3:GetObject")),
}


def _env(account: Account, owner: str = ACCT) -> Environment:
    who = Identity(
        identity_id=f"arn:aws:iam::{account.account_id}:user/alice",
        name="alice",
        type=IdentityType.USER,
        account=account.account_id,
        inline_policies=[InlinePolicy(name="all", statements=[_allow("*")])],
    )
    bucket = Resource(
        arn=BUCKET, name="data", service="s3", resource_type="bucket", account=owner
    )
    return Environment(
        environment_id="org",
        accounts=[account],
        identities=[who],
        resources=[bucket],
        policies=dict(POLICIES),
    )


def _decide(env: Environment, action: str, resource: str = BUCKET) -> DecisionEffect:
    return evaluate(env, env.identities[0], action, resource).effect


def test_every_level_must_allow() -> None:
    # Root allows everything, the OU only S3: IAM is blocked at the OU.
    env = _env(Account(account_id=ACCT, scp_levels=[["full"], ["s3-only"], ["full"]]))
    assert _decide(env, "s3:GetObject") is DecisionEffect.ALLOWED
    decision = evaluate(env, env.identities[0], "iam:CreateUser", "*")
    assert decision.effect is DecisionEffect.IMPLICIT_DENY
    assert decision.reason == "blocked by service control policy at level 1"


def test_one_allowing_policy_per_level_is_enough() -> None:
    env = _env(Account(account_id=ACCT, scp_levels=[["full"], ["s3-only", "iam-only"]]))
    assert _decide(env, "iam:CreateUser", "*") is DecisionEffect.ALLOWED
    # But levels intersect: S3 at one level and IAM at the next allows neither.
    env = _env(Account(account_id=ACCT, scp_levels=[["s3-only"], ["iam-only"]]))
    assert _decide(env, "s3:GetObject") is DecisionEffect.IMPLICIT_DENY
    assert _decide(env, "iam:CreateUser", "*") is DecisionEffect.IMPLICIT_DENY


def test_a_deny_at_any_level_wins() -> None:
    env = _env(Account(account_id=ACCT, scp_levels=[["full", "no-delete"], ["full"]]))
    assert _decide(env, "s3:DeleteBucket") is DecisionEffect.EXPLICIT_DENY
    assert _decide(env, "s3:GetObject") is DecisionEffect.ALLOWED


def test_empty_and_unknown_levels_are_skipped() -> None:
    env = _env(Account(account_id=ACCT, scp_levels=[["full"], [], ["missing"], ["full"]]))
    assert _decide(env, "iam:CreateUser", "*") is DecisionEffect.ALLOWED


def test_management_account_is_exempt() -> None:
    env = _env(
        Account(account_id=MGMT, scp_levels=[["s3-only"]], is_management=True), owner=MGMT
    )
    assert _decide(env, "iam:CreateUser", "*") is DecisionEffect.ALLOWED


def test_legacy_scp_ids_are_one_level() -> None:
    account = Account(account_id=ACCT, scp_ids=["full", "s3-only"])
    assert account.effective_scp_levels() == [["full", "s3-only"]]
    assert _decide(_env(account), "iam:CreateUser", "*") is DecisionEffect.ALLOWED
    account = Account(account_id=ACCT, scp_ids=["s3-only"])
    assert _decide(_env(account), "iam:CreateUser", "*") is DecisionEffect.IMPLICIT_DENY
    # scp_levels wins when both are present.
    both = Account(account_id=ACCT, scp_ids=["s3-only"], scp_levels=[["full"]])
    assert both.effective_scp_levels() == [["full"]]


def test_rcps_cap_requests_to_the_accounts_resources() -> None:
    env = _env(
        Account(account_id=ACCT, rcp_levels=[["rcp-full", "rcp-no-put"], ["rcp-full"]])
    )
    assert _decide(env, "s3:PutObject") is DecisionEffect.EXPLICIT_DENY
    assert _decide(env, "s3:GetObject") is DecisionEffect.ALLOWED
    env = _env(Account(account_id=ACCT, rcp_levels=[["rcp-full"], ["rcp-get-only"]]))
    decision = evaluate(env, env.identities[0], "s3:ListBucket", BUCKET)
    assert decision.reason == "blocked by resource control policy at level 1"


def test_rcps_skip_unsupported_services_and_the_management_account() -> None:
    env = _env(Account(account_id=ACCT, rcp_levels=[["rcp-get-only"]]))
    # IAM is not a service RCPs govern.
    assert (
        _decide(env, "iam:CreateUser", f"arn:aws:iam::{ACCT}:user/x")
        is DecisionEffect.ALLOWED
    )
    env = _env(
        Account(account_id=MGMT, rcp_levels=[["rcp-get-only"]], is_management=True),
        owner=MGMT,
    )
    assert _decide(env, "s3:PutObject") is DecisionEffect.ALLOWED


def test_rcps_find_the_owner_of_arns_without_an_account() -> None:
    # S3 ARNs carry no account id; the resource record says who owns the bucket.
    env = _env(Account(account_id=ACCT, rcp_levels=[["rcp-no-put"]]))
    assert _decide(env, "s3:PutObject") is DecisionEffect.EXPLICIT_DENY
    # An unknown bucket has no owner on record, so no RCP applies.
    assert (
        _decide(env, "s3:PutObject", "arn:aws:s3:::elsewhere") is DecisionEffect.ALLOWED
    )


def test_old_environment_files_still_load() -> None:
    root = Path(__file__).resolve().parents[2]
    for path in sorted((root / "scenarios").glob("*/environment.json")):
        env = Environment.model_validate(json.loads(path.read_text("utf-8")))
        for account in env.accounts:
            assert account.scp_levels == [] and account.rcp_levels == []
            assert not account.is_management
        assert env.organizational_units == []


@pytest.mark.parametrize("kind", ["scp", "rcp"])
def test_policy_kind_round_trips(kind: str) -> None:
    assert PolicyKind(kind).value == kind
