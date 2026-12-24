"""Evaluator edge cases: NotPrincipal, conditional denies, cross-account, gaps."""

from __future__ import annotations

from typing import Any

from trustmesh.graph import build_graph
from trustmesh.ingest.aws import parse_policy_document, parse_trust_statements
from trustmesh.ir.edges import EdgeConfidence, EdgeVerb
from trustmesh.ir.models import (
    Account,
    Environment,
    Identity,
    IdentityType,
    InlinePolicy,
    PolicyKind,
    Resource,
)
from trustmesh.policy.context import RequestContext
from trustmesh.policy.evaluator import DecisionEffect, evaluate, identity_allow_resources

ACCT = "111122223333"
OTHER = "444455556666"
BUCKET = "arn:aws:s3:::vault"
MFA = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}


def _doc(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _user(
    name: str, *statements: dict[str, Any], account: str = ACCT, **fields: Any
) -> Identity:
    inline = parse_policy_document(
        _doc(*statements), policy_id="x", name=name, kind=PolicyKind.INLINE
    ).statements
    return Identity(
        identity_id=f"arn:aws:iam::{account}:user/{name}",
        name=name,
        type=IdentityType.USER,
        account=account,
        inline_policies=[InlinePolicy(name=f"{name}-policy", statements=inline)]
        if statements
        else [],
        **fields,
    )


def _bucket_env(
    identities: list[Identity], *statements: dict[str, Any], **extra: Any
) -> Environment:
    policy = parse_policy_document(
        _doc(*statements),
        policy_id=f"{BUCKET}::resource-policy",
        name="bucket",
        kind=PolicyKind.RESOURCE,
        attached_to=BUCKET,
    )
    return Environment(
        environment_id="vault",
        accounts=[Account(account_id=ACCT), Account(account_id=OTHER)],
        identities=identities,
        resources=[
            Resource(
                arn=BUCKET,
                name="vault",
                service="s3",
                resource_type="bucket",
                account=ACCT,
                resource_policy_id=policy.policy_id,
            )
        ],
        policies={policy.policy_id: policy, **extra.get("policies", {})},
    )


READ = {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"{BUCKET}/*"}


def test_not_principal_denies_everyone_but_the_exception() -> None:
    admin = _user("admin", READ)
    dev = _user("dev", READ)
    env = _bucket_env(
        [admin, dev],
        {
            "Sid": "OnlyAdmin",
            "Effect": "Deny",
            "NotPrincipal": {"AWS": admin.identity_id},
            "Action": "s3:*",
            "Resource": f"{BUCKET}/*",
        },
    )
    assert evaluate(env, admin, "s3:GetObject", f"{BUCKET}/k").allowed
    denied = evaluate(env, dev, "s3:GetObject", f"{BUCKET}/k")
    assert denied.effect is DecisionEffect.EXPLICIT_DENY
    assert denied.deny_refs[0].sid == "OnlyAdmin"


def test_a_deny_that_might_apply_leaves_the_allow_conditional() -> None:
    dev = _user(
        "dev",
        READ,
        {
            "Sid": "NoMfaNoData",
            "Effect": "Deny",
            "Action": "s3:*",
            "Resource": "*",
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}},
        },
    )
    env = _bucket_env(
        [dev],
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:ListBucket",
            "Resource": BUCKET,
        },
    )
    decision = evaluate(env, dev, "s3:GetObject", f"{BUCKET}/k")
    assert decision.allowed and decision.conditional
    assert [r.sid for r in decision.deny_refs] == ["NoMfaNoData"]
    assert decision.unproven_conditions
    with_mfa = evaluate(
        env,
        dev,
        "s3:GetObject",
        f"{BUCKET}/k",
        RequestContext({"aws:MultiFactorAuthPresent": ("true",)}),
    )
    assert with_mfa.allowed and not with_mfa.conditional and not with_mfa.deny_refs


def test_cross_account_access_needs_both_sides() -> None:
    outsider = _user("outsider", READ, account=OTHER)
    granted = _bucket_env(
        [outsider],
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{OTHER}:root"},
            "Action": "s3:GetObject",
            "Resource": f"{BUCKET}/*",
        },
    )
    assert evaluate(granted, outsider, "s3:GetObject", f"{BUCKET}/k").allowed
    resource_only = _bucket_env(
        [_user("outsider", account=OTHER)],
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": f"{BUCKET}/*",
        },
    )
    lone = resource_only.identities[0]
    assert not evaluate(resource_only, lone, "s3:GetObject", f"{BUCKET}/k").allowed


def test_statements_that_do_not_apply_are_passed_over() -> None:
    dev = _user(
        "dev",
        {"Effect": "Deny", "Action": "iam:*", "Resource": "*"},
        {**READ, "Condition": MFA},
        {**READ, "Condition": {"Bool": {"aws:SecureTransport": "true"}}},
        {
            "Effect": "Allow",
            "Action": "s3:PutObject",
            "NotResource": f"{BUCKET}/locked/*",
        },
        {
            "Effect": "Allow",
            "Action": "s3:DeleteObject",
            "Resource": f"{BUCKET}/*",
            "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
        },
    )
    env = _bucket_env(
        [dev],
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{OTHER}:root"},
            "Action": "s3:*",
            "Resource": "*",
        },
        {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
    )
    read = evaluate(env, dev, "s3:GetObject", f"{BUCKET}/k")
    assert read.allowed and read.conditional
    assert len(read.allow_refs) == 1  # the first conditional allow, not the second
    assert evaluate(env, dev, "s3:PutObject", f"{BUCKET}/open").allowed
    assert not evaluate(env, dev, "s3:PutObject", f"{BUCKET}/locked/k").allowed
    outside = RequestContext({"aws:SourceIp": ("203.0.113.1",)})
    assert not evaluate(env, dev, "s3:DeleteObject", f"{BUCKET}/k", outside).allowed


def test_missing_boundary_and_resource_policies_do_not_deny() -> None:
    dev = _user(
        "dev",
        READ,
        {"Effect": "Allow", "Action": "sts:GetCallerIdentity"},
        permission_boundary_id="arn:aws:iam::aws:policy/Missing",
        attached_policy_ids=["arn:aws:iam::aws:policy/NeverIngested"],
    )
    env = Environment(
        environment_id="gaps",
        accounts=[Account(account_id=ACCT)],
        identities=[dev],
        resources=[
            Resource(
                arn=BUCKET,
                name="vault",
                service="s3",
                resource_type="bucket",
                account=ACCT,
                resource_policy_id="never-ingested",
            )
        ],
    )
    assert evaluate(env, dev, "s3:GetObject", f"{BUCKET}/k").allowed
    assert evaluate(env, dev, "sts:GetCallerIdentity", "*").allowed


def test_identity_allow_resources_classifies_statement_scopes() -> None:
    group = Identity(
        identity_id=f"arn:aws:iam::{ACCT}:group/ops",
        name="ops",
        type=IdentityType.GROUP,
        account=ACCT,
        inline_policies=[
            InlinePolicy(
                name="ops",
                statements=parse_policy_document(
                    _doc(
                        {
                            "Effect": "Allow",
                            "Action": "iam:PassRole",
                            "NotResource": "arn:aws:iam::*:role/admin",
                        }
                    ),
                    policy_id="g",
                    name="ops",
                    kind=PolicyKind.INLINE,
                ).statements,
            )
        ],
    )
    dev = _user(
        "dev",
        {
            "Effect": "Allow",
            "Action": "iam:PassRole",
            "Resource": [f"arn:aws:iam::{ACCT}:role/app", "arn:aws:iam::*:role/svc-*"],
        },
        group_ids=[group.identity_id, f"arn:aws:iam::{ACCT}:group/gone"],
    )
    env = Environment(
        environment_id="scopes",
        accounts=[Account(account_id=ACCT)],
        identities=[dev, group],
    )
    broad, concrete, wildcards = identity_allow_resources(env, dev, "iam:PassRole")
    assert broad is True
    assert concrete == {f"arn:aws:iam::{ACCT}:role/app"}
    assert wildcards == ["arn:aws:iam::*:role/svc-*"]


# -- trust policy denies in the graph ----------------------------------------------


def _trusting_role(*statements: dict[str, Any]) -> Identity:
    arn = f"arn:aws:iam::{ACCT}:role/shared"
    return Identity(
        identity_id=arn,
        name="shared",
        type=IdentityType.ROLE,
        account=ACCT,
        trust_policy=parse_trust_statements(_doc(*statements), role_id=arn),
    )


def _assume(env: Environment) -> dict[str, Any]:
    graph = build_graph(env)
    return {e.src: e for e in graph.edges if e.verb is EdgeVerb.CAN_ASSUME}


def test_trust_denies_remove_or_qualify_assume_edges() -> None:
    dev = _user("dev")
    ops = _user("ops")
    lead = _user("lead")
    temp = _user("temp")
    partner_root = f"arn:aws:iam::{OTHER}:root"
    role = _trusting_role(
        {
            "Effect": "Allow",
            "Principal": {"AWS": [f"arn:aws:iam::{ACCT}:root", partner_root]},
            "Action": "sts:AssumeRole",
        },
        {
            "Effect": "Deny",
            "Principal": {"AWS": dev.identity_id},
            "Action": "sts:AssumeRole",
        },
        {
            "Effect": "Deny",
            "Principal": {"AWS": ops.identity_id},
            "Action": "sts:TagSession",
        },
        {
            "Effect": "Deny",
            "Principal": {"AWS": "*"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringNotEquals": {"aws:PrincipalOrgID": "o-mine"}},
        },
        {
            "Effect": "Deny",
            "NotPrincipal": {"AWS": [lead.identity_id, ops.identity_id, partner_root]},
            "Action": "sts:AssumeRole",
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        },
    )
    env = Environment(
        environment_id="perimeter",
        accounts=[Account(account_id=ACCT, org_id="o-mine")],
        identities=[dev, ops, lead, temp, role],
    )
    edges = _assume(env)
    assert edges[temp.identity_id].confidence is EdgeConfidence.CONDITIONAL
    assert dev.identity_id not in edges
    assert edges[ops.identity_id].confidence is EdgeConfidence.PROVEN
    # The partner's org is unknown, so the perimeter deny might apply.
    partner = edges[partner_root]
    assert partner.confidence is EdgeConfidence.CONDITIONAL
    assert partner.gating_conditions
    blocked = Environment(
        environment_id="perimeter",
        accounts=[
            Account(account_id=ACCT, org_id="o-mine"),
            Account(account_id=OTHER, org_id="o-theirs"),
        ],
        identities=[dev, ops, lead, role],
    )
    assert partner_root not in _assume(blocked)
    assert partner_root not in build_graph(blocked).nodes
