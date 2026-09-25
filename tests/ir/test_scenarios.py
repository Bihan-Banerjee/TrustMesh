"""The starter org must actually contain the four seeded escalation setups.

These are structural assertions on the fixture. They do not test the engine (it
does not exist yet); they lock the demo data so later phases have stable ground
truth to find paths against.
"""

from __future__ import annotations

import pytest

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.ir.models import Environment, IdentityType, PolicyKind, Sensitivity


@pytest.fixture()
def env() -> Environment:
    return build_starter_org()


def test_self_attach_setup_present(env: Environment) -> None:
    alice = env.identity_by_id("arn:aws:iam::111122223333:user/alice")
    assert alice is not None
    assert alice.type is IdentityType.USER
    actions = {
        action
        for inline in alice.inline_policies
        for stmt in inline.statements
        for action in stmt.actions
    }
    assert "iam:AttachUserPolicy" in actions


def test_passrole_lambda_setup_present(env: Environment) -> None:
    ci_policy_id = "arn:aws:iam::111122223333:policy/ci-deployer-permissions"
    policy = env.policies[ci_policy_id]
    actions = {action for stmt in policy.statements for action in stmt.actions}
    assert "iam:PassRole" in actions
    assert "lambda:CreateFunction" in actions


def test_cross_account_role_is_externally_assumable(env: Environment) -> None:
    partner = env.identity_by_id("arn:aws:iam::111122223333:role/partner-access")
    assert partner is not None
    assert partner.externally_assumable is True
    assert any(trust.cross_account for trust in env.trusts)


def test_pii_bucket_has_overbroad_resource_policy(env: Environment) -> None:
    bucket = env.resource_by_arn("arn:aws:s3:::acme-data-lake")
    assert bucket is not None
    assert bucket.sensitivity is Sensitivity.PII
    assert bucket.resource_policy_id is not None

    policy = env.policies[bucket.resource_policy_id]
    assert policy.kind is PolicyKind.RESOURCE
    actions = {action for stmt in policy.statements for action in stmt.actions}
    assert "s3:*" in actions
