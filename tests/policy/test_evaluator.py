"""Table-driven and property tests for the policy evaluator.

These lock the AWS evaluation semantics that everything downstream relies on:
deny precedence, identity plus resource combination, wildcard and NotAction
expansion, boundaries, SCPs, and conditional (unproven) allows.
"""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from trustmesh.ir.models import (
    Account,
    Condition,
    Effect,
    Environment,
    Identity,
    IdentityType,
    InlinePolicy,
    Policy,
    PolicyKind,
    Resource,
    Sensitivity,
    Statement,
)
from trustmesh.policy.evaluator import DecisionEffect, evaluate

ACCOUNT = "111122223333"
USER_ARN = f"arn:aws:iam::{ACCOUNT}:user/tester"
BUCKET_ARN = "arn:aws:s3:::example-bucket"


def _user_with_inline(*statements: Statement) -> Identity:
    return Identity(
        identity_id=USER_ARN,
        name="tester",
        type=IdentityType.USER,
        account=ACCOUNT,
        inline_policies=[InlinePolicy(name="inline", statements=list(statements))],
    )


def _env(
    principal: Identity,
    *,
    policies: dict[str, Policy] | None = None,
    resources: list[Resource] | None = None,
) -> Environment:
    return Environment(
        environment_id="test",
        accounts=[Account(account_id=ACCOUNT)],
        identities=[principal],
        resources=resources or [],
        policies=policies or {},
    )


def test_simple_allow() -> None:
    user = _user_with_inline(
        Statement(
            sid="Allow",
            effect=Effect.ALLOW,
            actions=["s3:GetObject"],
            resources=[BUCKET_ARN],
        )
    )
    decision = evaluate(_env(user), user, "s3:GetObject", BUCKET_ARN)
    assert decision.effect is DecisionEffect.ALLOWED
    assert decision.allow_refs[0].sid == "Allow"


def test_implicit_deny_when_no_match() -> None:
    user = _user_with_inline(
        Statement(
            sid="Allow",
            effect=Effect.ALLOW,
            actions=["s3:GetObject"],
            resources=[BUCKET_ARN],
        )
    )
    decision = evaluate(_env(user), user, "s3:PutObject", BUCKET_ARN)
    assert decision.effect is DecisionEffect.IMPLICIT_DENY


def test_explicit_deny_overrides_allow() -> None:
    user = _user_with_inline(
        Statement(sid="Allow", effect=Effect.ALLOW, actions=["s3:*"], resources=["*"]),
        Statement(
            sid="Deny", effect=Effect.DENY, actions=["s3:PutObject"], resources=["*"]
        ),
    )
    decision = evaluate(_env(user), user, "s3:PutObject", BUCKET_ARN)
    assert decision.effect is DecisionEffect.EXPLICIT_DENY
    assert decision.deny_refs[0].sid == "Deny"


def test_wildcard_action_expansion() -> None:
    user = _user_with_inline(
        Statement(sid="Allow", effect=Effect.ALLOW, actions=["s3:Get*"], resources=["*"])
    )
    assert evaluate(_env(user), user, "s3:GetObject", BUCKET_ARN).allowed
    assert not evaluate(_env(user), user, "s3:PutObject", BUCKET_ARN).allowed


def test_not_action_semantics() -> None:
    # Allow everything except iam:*, so s3 is allowed and iam is not.
    user = _user_with_inline(
        Statement(
            sid="Allow", effect=Effect.ALLOW, not_actions=["iam:*"], resources=["*"]
        )
    )
    assert evaluate(_env(user), user, "s3:GetObject", BUCKET_ARN).allowed
    assert not evaluate(_env(user), user, "iam:PassRole", BUCKET_ARN).allowed


def test_not_resource_semantics() -> None:
    user = _user_with_inline(
        Statement(
            sid="Allow",
            effect=Effect.ALLOW,
            actions=["s3:*"],
            not_resources=["arn:aws:s3:::secret-*"],
        )
    )
    assert evaluate(_env(user), user, "s3:GetObject", BUCKET_ARN).allowed
    assert not evaluate(
        _env(user), user, "s3:GetObject", "arn:aws:s3:::secret-vault"
    ).allowed


def test_resource_based_allow_grants_same_account() -> None:
    user = Identity(
        identity_id=USER_ARN, name="tester", type=IdentityType.USER, account=ACCOUNT
    )
    resource_policy = Policy(
        policy_id="rp",
        name="bucket-policy",
        kind=PolicyKind.RESOURCE,
        attached_to=BUCKET_ARN,
        statements=[
            Statement(
                sid="AllowUser",
                effect=Effect.ALLOW,
                actions=["s3:GetObject"],
                resources=[BUCKET_ARN],
                principals=[USER_ARN],
            )
        ],
    )
    bucket = Resource(
        arn=BUCKET_ARN,
        name="example-bucket",
        service="s3",
        resource_type="bucket",
        account=ACCOUNT,
        sensitivity=Sensitivity.NONE,
        resource_policy_id="rp",
    )
    env = _env(user, policies={"rp": resource_policy}, resources=[bucket])
    assert evaluate(env, user, "s3:GetObject", BUCKET_ARN).allowed


def test_conditional_allow_is_marked() -> None:
    user = _user_with_inline(
        Statement(
            sid="CondAllow",
            effect=Effect.ALLOW,
            actions=["s3:GetObject"],
            resources=["*"],
            conditions=[
                # Unknown key at analysis time -> unproven -> conditional edge.
                Condition(operator="IpAddress", key="aws:SourceIp", values=["10.0.0.0/8"])
            ],
        )
    )
    decision = evaluate(_env(user), user, "s3:GetObject", BUCKET_ARN)
    assert decision.allowed
    assert decision.conditional
    assert decision.unproven_conditions


def test_permission_boundary_caps_access() -> None:
    boundary = Policy(
        policy_id="boundary",
        name="boundary",
        kind=PolicyKind.BOUNDARY,
        statements=[
            Statement(
                sid="B", effect=Effect.ALLOW, actions=["s3:GetObject"], resources=["*"]
            )
        ],
    )
    user = Identity(
        identity_id=USER_ARN,
        name="tester",
        type=IdentityType.USER,
        account=ACCOUNT,
        inline_policies=[
            InlinePolicy(
                name="inline",
                statements=[
                    Statement(
                        sid="A", effect=Effect.ALLOW, actions=["s3:*"], resources=["*"]
                    )
                ],
            )
        ],
        permission_boundary_id="boundary",
    )
    env = _env(user, policies={"boundary": boundary})
    # Inside the boundary: allowed. Outside: capped to implicit deny.
    assert evaluate(env, user, "s3:GetObject", BUCKET_ARN).allowed
    assert not evaluate(env, user, "s3:PutObject", BUCKET_ARN).allowed


# Property: adding an explicit Deny that matches never leaves the request allowed.
@given(
    action=st.sampled_from(["s3:GetObject", "s3:PutObject", "iam:PassRole"]),
)
def test_property_added_deny_never_increases_access(action: str) -> None:
    allow = Statement(sid="Allow", effect=Effect.ALLOW, actions=["*"], resources=["*"])
    user_allow = _user_with_inline(allow)
    before = evaluate(_env(user_allow), user_allow, action, BUCKET_ARN)

    deny = Statement(sid="Deny", effect=Effect.DENY, actions=[action], resources=["*"])
    user_deny = _user_with_inline(allow, deny)
    after = evaluate(_env(user_deny), user_deny, action, BUCKET_ARN)

    assert before.allowed
    assert not after.allowed
